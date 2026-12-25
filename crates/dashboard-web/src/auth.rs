use js_sys::{Array, ArrayBuffer, Date, Object, Promise, Reflect, Uint8Array};
use tixology_identity::{NostrSigner, client::Operation};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    AesGcmParams, Crypto, CryptoKey, Headers, IdbDatabase, IdbRequest, IdbTransaction,
    IdbTransactionMode, RequestCache, RequestCredentials, RequestInit, RequestMode,
    RequestRedirect, Response, WorkerGlobalScope,
};
use zeroize::Zeroizing;

fn scope() -> Result<WorkerGlobalScope, JsValue> {
    js_sys::global()
        .dyn_into()
        .map_err(|_| JsValue::from_str("dashboard signer requires a worker"))
}

fn get(object: &JsValue, name: &str) -> Result<JsValue, JsValue> {
    Reflect::get(object, &JsValue::from_str(name))
}

fn put(object: &Object, name: &str, value: &JsValue) -> Result<(), JsValue> {
    Reflect::set(object, &JsValue::from_str(name), value).map(|_| ())
}

fn random<const N: usize>(crypto: &Crypto, bytes: &mut [u8; N]) -> Result<(), JsValue> {
    crypto.get_random_values_with_u8_array(bytes).map(|_| ())
}

fn parameters(origin: &str, iv: &Uint8Array) -> AesGcmParams {
    let params = AesGcmParams::new_with_u8_array("AES-GCM", iv);
    let aad = Uint8Array::from(format!("tix-dashboard-key-v1|{origin}").as_bytes());
    params.set_additional_data_u8_array(&aad);
    params
}

const STORE: &str = "keys";
const SLOT: &str = "viewer";

struct KeyStore(IdbDatabase);

impl Drop for KeyStore {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl KeyStore {
    async fn open(worker: &WorkerGlobalScope) -> Result<Self, JsValue> {
        let database = worker
            .indexed_db()?
            .ok_or("browser key store unavailable")?;
        let request = database.open_with_u32("tix-dashboard", 1)?;
        let upgrade_request = request.clone();
        let upgrade = Closure::<dyn FnMut()>::new(move || {
            if let Ok(db) = upgrade_request
                .result()
                .and_then(JsCast::dyn_into::<IdbDatabase>)
            {
                let _ = db.create_object_store(STORE);
            }
        });
        request.set_onupgradeneeded(Some(upgrade.as_ref().unchecked_ref()));
        let completion = Promise::new(&mut |resolve, reject| {
            request.set_onsuccess(Some(&resolve));
            request.set_onerror(Some(&reject));
            request.set_onblocked(Some(&reject));
        });
        let outcome = JsFuture::from(completion).await;
        request.set_onupgradeneeded(None);
        request.set_onsuccess(None);
        request.set_onerror(None);
        request.set_onblocked(None);
        outcome?;
        Ok(Self(request.result()?.dyn_into()?))
    }

    async fn read(&self) -> Result<JsValue, JsValue> {
        let tx = self.0.transaction_with_str(STORE)?;
        let request = tx.object_store(STORE)?.get(&JsValue::from_str(SLOT))?;
        request_result(&request).await
    }

    async fn remove(&self, sealed: &[u8; 48]) -> Result<bool, JsValue> {
        let tx = self
            .0
            .transaction_with_str_and_mode(STORE, IdbTransactionMode::Readwrite)?;
        let store = tx.object_store(STORE)?;
        let key = JsValue::from_str(SLOT);
        let record = request_result(&store.get(&key)?).await?;
        if record.is_undefined() || sealed_bytes(&record)? != *sealed {
            return Ok(false);
        }
        store.delete(&key)?;
        transaction_complete(&tx).await?;
        Ok(true)
    }

    async fn insert(&self, record: &Object) -> Result<(), JsValue> {
        let tx = self
            .0
            .transaction_with_str_and_mode(STORE, IdbTransactionMode::Readwrite)?;
        tx.object_store(STORE)?
            .add_with_key(record, &JsValue::from_str(SLOT))?;
        transaction_complete(&tx).await
    }
}

fn sealed_bytes(record: &JsValue) -> Result<[u8; 48], JsValue> {
    let buffer: ArrayBuffer = get(record, "sealed")?.dyn_into()?;
    if buffer.byte_length() != 48 {
        return Err(JsValue::from_str("invalid wrapped dashboard key"));
    }
    let mut sealed = [0; 48];
    Uint8Array::new(&buffer).copy_to(&mut sealed);
    Ok(sealed)
}

async fn request_result(request: &IdbRequest) -> Result<JsValue, JsValue> {
    let completion = Promise::new(&mut |resolve, reject| {
        request.set_onsuccess(Some(&resolve));
        request.set_onerror(Some(&reject));
    });
    let outcome = JsFuture::from(completion).await;
    request.set_onsuccess(None);
    request.set_onerror(None);
    outcome?;
    request.result()
}

async fn transaction_complete(tx: &IdbTransaction) -> Result<(), JsValue> {
    let completion = Promise::new(&mut |resolve, reject| {
        tx.set_oncomplete(Some(&resolve));
        tx.set_onabort(Some(&reject));
    });
    let outcome = JsFuture::from(completion).await;
    tx.set_oncomplete(None);
    tx.set_onabort(None);
    outcome.map(|_| ())
}

#[wasm_bindgen]
pub struct BrowserSigner {
    signer: NostrSigner,
    sealed: [u8; 48],
    existing: bool,
}

#[wasm_bindgen]
impl BrowserSigner {
    /// Open an existing key. Create one only after an explicit pairing action.
    pub async fn load(create: bool) -> Result<Option<BrowserSigner>, JsValue> {
        let worker = scope()?;
        let store = KeyStore::open(&worker).await?;
        let record = store.read().await?;
        if !record.is_undefined() {
            return Self::open(&worker, &record).await.map(Some);
        }
        if !create {
            return Ok(None);
        }
        let (signer, record) = Self::create(&worker).await?;
        if let Err(error) = store.insert(&record).await {
            // Another tab can create the key between the read and insert.
            // Only reuse the record that won the committed add.
            let stored = store.read().await?;
            if stored.is_undefined() {
                return Err(error);
            }
            return Self::open(&worker, &stored).await.map(Some);
        }
        Ok(Some(Self {
            signer,
            sealed: sealed_bytes(&record)?,
            existing: false,
        }))
    }

    /// Check the stored identity before sending a new signed request.
    pub async fn is_current(&self) -> Result<bool, JsValue> {
        let record = KeyStore::open(&scope()?).await?.read().await?;
        Ok(!record.is_undefined() && sealed_bytes(&record)? == self.sealed)
    }

    /// Delete only the record belonging to this signer.
    pub async fn remove(&self) -> Result<bool, JsValue> {
        KeyStore::open(&scope()?).await?.remove(&self.sealed).await
    }

    pub fn existing(&self) -> bool {
        self.existing
    }

    pub fn public_key(&self) -> String {
        self.signer.public_key()
    }

    pub async fn task(&self, project: &str, id: String) -> Result<Response, JsValue> {
        self.perform(project, Operation::Task { id }).await
    }

    pub async fn tasks(
        &self,
        project: &str,
        branch: String,
        limit: u32,
    ) -> Result<Response, JsValue> {
        let limit =
            u8::try_from(limit).map_err(|_| JsValue::from_str("invalid dashboard limit"))?;
        self.perform(project, Operation::Tasks { branch, limit })
            .await
    }

    pub async fn rdf(&self, project: &str, action: &str, body: &str) -> Result<Response, JsValue> {
        let operation =
            Operation::rdf_for_server_validation(action, body).map_err(JsValue::from_str)?;
        js_sys::JSON::parse(body).map_err(|_| JsValue::from_str("invalid dashboard RDF query"))?;
        self.perform(project, operation).await
    }

    pub async fn dashboard_access(
        &self,
        project: &str,
        scope: String,
    ) -> Result<Response, JsValue> {
        self.perform(project, Operation::DashboardAccess { scope })
            .await
    }

    pub async fn dashboard_read(
        &self,
        project: &str,
        scope: String,
        limit: u32,
    ) -> Result<Response, JsValue> {
        let limit =
            u8::try_from(limit).map_err(|_| JsValue::from_str("invalid dashboard limit"))?;
        self.perform(project, Operation::DashboardRead { scope, limit })
            .await
    }

    pub async fn dashboard_status(
        &self,
        project: &str,
        scope: String,
        limit: u32,
    ) -> Result<Response, JsValue> {
        let limit =
            u8::try_from(limit).map_err(|_| JsValue::from_str("invalid dashboard status limit"))?;
        self.perform(project, Operation::DashboardStatus { scope, limit })
            .await
    }

    pub async fn dashboard_task(
        &self,
        project: &str,
        scope: String,
        id: String,
    ) -> Result<Response, JsValue> {
        self.perform(project, Operation::DashboardTask { scope, id })
            .await
    }

    pub async fn dashboard_phase(
        &self,
        project: &str,
        scope: String,
        phase: String,
        limit: u32,
    ) -> Result<Response, JsValue> {
        let limit =
            u8::try_from(limit).map_err(|_| JsValue::from_str("invalid dashboard phase limit"))?;
        self.perform(
            project,
            Operation::DashboardPhase {
                scope,
                phase,
                limit,
            },
        )
        .await
    }

    pub async fn invitation_preview(
        &self,
        project: &str,
        invitation_id: String,
        secret: String,
    ) -> Result<Response, JsValue> {
        self.perform(
            project,
            Operation::InvitationPreview {
                invitation_id,
                secret,
            },
        )
        .await
    }

    pub async fn pair(
        &self,
        project: &str,
        invitation_id: String,
        secret: String,
    ) -> Result<Response, JsValue> {
        self.perform(
            project,
            Operation::Pair {
                invitation_id,
                secret,
            },
        )
        .await
    }

    pub async fn invitation_receipt(
        &self,
        project: &str,
        invitation_id: String,
    ) -> Result<Response, JsValue> {
        self.perform(project, Operation::InvitationReceipt { invitation_id })
            .await
    }
}

impl BrowserSigner {
    async fn create(worker: &WorkerGlobalScope) -> Result<(NostrSigner, Object), JsValue> {
        let origin = worker.location().origin();
        let crypto = worker.crypto()?;
        let subtle = crypto.subtle();
        let key_options = Object::new();
        put(&key_options, "name", &JsValue::from_str("AES-GCM"))?;
        put(&key_options, "length", &JsValue::from_f64(256.0))?;
        let uses = Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt"));
        let wrapping: CryptoKey =
            JsFuture::from(subtle.generate_key_with_object(&key_options, false, &uses)?)
                .await?
                .dyn_into()?;
        let mut iv = [0; 12];
        random(&crypto, &mut iv)?;
        let iv = Uint8Array::from(iv.as_slice());
        let mut secret = Zeroizing::new([0; 32]);
        random(&crypto, &mut secret)?;
        let signer =
            NostrSigner::new(&secret).map_err(|_| JsValue::from_str("invalid generated key"))?;
        let sealed = JsFuture::from(subtle.encrypt_with_object_and_u8_array(
            &parameters(&origin, &iv),
            &wrapping,
            secret.as_mut(),
        )?)
        .await?;
        let record = Object::new();
        put(&record, "wrapping", &wrapping)?;
        put(&record, "iv", &iv)?;
        put(&record, "sealed", &sealed)?;
        Ok((signer, record))
    }

    async fn open(worker: &WorkerGlobalScope, record: &JsValue) -> Result<Self, JsValue> {
        let origin = worker.location().origin();
        let wrapping: CryptoKey = get(record, "wrapping")?.dyn_into()?;
        let iv: Uint8Array = get(record, "iv")?.dyn_into()?;
        let sealed: ArrayBuffer = get(record, "sealed")?.dyn_into()?;
        if wrapping.extractable() || iv.length() != 12 || sealed.byte_length() != 48 {
            return Err(JsValue::from_str("invalid wrapped dashboard key"));
        }
        let decrypted = JsFuture::from(
            worker
                .crypto()?
                .subtle()
                .decrypt_with_object_and_buffer_source(
                    &parameters(&origin, &iv),
                    &wrapping,
                    &sealed,
                )?,
        )
        .await?;
        let view = Uint8Array::new(&decrypted);
        let mut secret = Zeroizing::new([0; 32]);
        view.copy_to(secret.as_mut());
        view.fill(0, 0, view.length());
        let signer =
            NostrSigner::new(&secret).map_err(|_| JsValue::from_str("invalid dashboard key"))?;
        Ok(Self {
            signer,
            sealed: sealed_bytes(record)?,
            existing: true,
        })
    }

    /// Sign and send only a compiled dashboard operation to this worker's origin.
    async fn perform(&self, project: &str, operation: Operation) -> Result<Response, JsValue> {
        let route = operation.route(project).map_err(JsValue::from_str)?;
        let worker = scope()?;
        let origin = worker.location().origin();
        let url = format!("{origin}{}", route.path);
        let crypto = worker.crypto()?;
        let mut nonce = [0; 16];
        let mut aux = Zeroizing::new([0; 32]);
        random(&crypto, &mut nonce)?;
        random(&crypto, &mut aux)?;
        let now = (Date::now() / 1000.0).floor() as i64;
        let header = self
            .signer
            .sign(
                &url,
                route.method,
                &route.body,
                now,
                &hex::encode(nonce),
                &aux,
            )
            .map_err(|_| JsValue::from_str("dashboard signing failed"))?;
        let headers = Headers::new()?;
        headers.set("Authorization", &header)?;
        let request = RequestInit::new();
        request.set_method(route.method);
        request.set_mode(RequestMode::SameOrigin);
        request.set_cache(RequestCache::NoStore);
        request.set_credentials(RequestCredentials::Omit);
        request.set_redirect(RequestRedirect::Error);
        if !route.body.is_empty() {
            headers.set("Content-Type", "application/json")?;
            request.set_body_opt_u8_array(Some(&Uint8Array::from(route.body.as_slice())));
        }
        request.set_headers(&headers);
        JsFuture::from(worker.fetch_with_str_and_init(&url, &request))
            .await?
            .dyn_into()
    }
}

#[cfg(feature = "fixture")]
#[wasm_bindgen]
pub fn synthetic_vector() -> Result<String, JsValue> {
    use tixology_identity::client::Request;

    let request = Request::new(
        "https://dashboard.example",
        "demo",
        Operation::Pair {
            invitation_id: "11".repeat(16),
            secret: "22".repeat(32),
        },
    )
    .map_err(JsValue::from_str)?;
    let mut key = [0; 32];
    key[31] = 1;
    let signed = NostrSigner::new(&key)
        .and_then(|signer| {
            signer.sign(
                request.url().as_str(),
                request.method(),
                request.body(),
                1_700_000_000,
                "fixture",
                &[7; 32],
            )
        })
        .map_err(|_| JsValue::from_str("synthetic fixture failed"))?;
    Ok(serde_json::json!({
        "header": signed,
        "method": request.method(),
        "url": request.url().as_str(),
        "body": String::from_utf8_lossy(request.body()),
    })
    .to_string())
}
