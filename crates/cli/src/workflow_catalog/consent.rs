use std::io::{BufRead, IsTerminal};

use super::*;

const CONSENT_NAME: &str = "workflow-catalog-consent.json";
const CONSENT_LOCK: &str = "workflow-catalog-consent.json.lock";
const MAX_CONSENT_BYTES: usize = 32 * 1024;
const PUBLISHER: &str = "Epiphytic/tixology";
const SOURCE: &str = "installed CLI bundle";

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Show the locally stored consent and exact package baselines
    Inspect,
    /// Approve compatible updates based on this CLI's bundled packages
    Enable,
    /// Disable compatible updates from the bundled packages
    Revoke,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Enabled,
    Declined,
    Revoked,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    format_version: u32,
    publisher: String,
    source: String,
    status: Status,
    baselines: Vec<Baseline>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    id: String,
    version: String,
    digest: String,
    engine_version: u32,
    vocabulary: String,
}

impl Consent {
    fn new(status: Status, baselines: Vec<Baseline>) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            publisher: PUBLISHER.to_owned(),
            source: SOURCE.to_owned(),
            status,
            baselines,
        }
    }

    fn enabled(official: &[Entry]) -> Self {
        Self::new(
            Status::Enabled,
            official
                .iter()
                .map(|entry| Baseline {
                    id: entry.id.clone(),
                    version: entry.version.clone(),
                    digest: entry.digest.clone(),
                    engine_version: entry.engine_version,
                    vocabulary: entry.vocabulary.clone(),
                })
                .collect(),
        )
    }

    fn read(directory: &Path) -> Result<Option<Self>> {
        check_path(directory, true)?;
        let Some(bytes) =
            read_bounded(&directory.join(CONSENT_NAME), MAX_CONSENT_BYTES, "consent")?
        else {
            return Ok(None);
        };
        let error =
            || invalid("invalid consent record; run tix workflow catalog consent revoke or enable");
        let consent: Self = serde_json::from_slice(&bytes).map_err(|_| error())?;
        let mut ids = BTreeSet::new();
        let has_baselines = !consent.baselines.is_empty();
        if consent.format_version != FORMAT_VERSION
            || consent.publisher != PUBLISHER
            || consent.source != SOURCE
            || consent.baselines.len() > MAX_ENTRIES
            || (consent.status == Status::Enabled) != has_baselines
            || consent.baselines.iter().any(|base| {
                base.digest.len() != 64
                    || !base
                        .digest
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    || !ids.insert(&base.id)
            })
        {
            return Err(error());
        }
        Ok(Some(consent))
    }

    fn save(&self, directory: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self).map_err(failure)?;
        if bytes.len() > MAX_CONSENT_BYTES || self.baselines.len() > MAX_ENTRIES {
            return Err(invalid("consent exceeds the size limit"));
        }
        save_atomic(
            directory,
            &directory.join(CONSENT_NAME),
            ".workflow-catalog-consent.stage-",
            &bytes,
        )
    }
}

fn lock_consent(directory: &Path) -> Result<fs::File> {
    let lock_path = directory.join(CONSENT_LOCK);
    check_path(directory, true)?;
    check_path(&lock_path, false)?;
    lock_for_write(directory, &directory.join(CONSENT_NAME), &lock_path)
}

fn print(value: &Value) -> Result<()> {
    writeln!(io::stdout().lock(), "{value}").map_err(failure)
}

pub(super) fn run(directory: &Path, command: &Command) -> Result<()> {
    let consent = match command {
        Command::Inspect => match Consent::read(directory)? {
            Some(consent) => consent,
            None => {
                return print(&json!({
                    "format_version": FORMAT_VERSION,
                    "status": "absent",
                    "publisher": PUBLISHER,
                    "source": SOURCE,
                    "baselines": [],
                }));
            }
        },
        Command::Enable | Command::Revoke => {
            let consent = match command {
                Command::Enable => Consent::enabled(&bundled_entries()?),
                _ => Consent::new(Status::Revoked, Vec::new()),
            };
            ensure_directory(directory)?;
            let _lock = lock_consent(directory)?;
            consent.save(directory)?;
            consent
        }
    };
    print(&serde_json::to_value(consent).map_err(failure)?)
}

pub(super) fn upgrade(directory: &Path, preview: bool) -> Result<()> {
    print(&upgrade_with(directory, &bundled_entries()?, preview)?)
}

fn upgrade_with(directory: &Path, official: &[Entry], preview: bool) -> Result<Value> {
    let path = directory.join(NAME);
    let consent = Consent::read(directory)?;
    let catalog = Catalog::read(&path, official)?;
    let plan = Upgrade::plan(&catalog, official, consent.as_ref())?;
    let fits = catalog.entries.len() + plan.additions.len() <= MAX_ENTRIES;
    if preview || plan.additions.is_empty() {
        return Ok(plan.report(preview, fits));
    }
    if !fits {
        return Err(invalid(CAPACITY_MESSAGE));
    }

    // The consent lock protects the decision through catalog replacement.
    let lock_path = directory.join(LOCK_NAME);
    check_path(&lock_path, false)?;
    let _catalog_lock = lock_for_write(directory, &path, &lock_path)?;
    let _consent_lock = lock_consent(directory)?;
    let mut catalog = Catalog::read(&path, official)?;
    let consent = Consent::read(directory)?;
    let plan = Upgrade::plan(&catalog, official, consent.as_ref())?;
    if catalog.entries.len() + plan.additions.len() > MAX_ENTRIES {
        return Err(invalid(CAPACITY_MESSAGE));
    }
    if !plan.additions.is_empty() {
        for index in &plan.additions {
            catalog
                .entries
                .push(Entry::parse(official[*index].source.clone(), OFFICIAL)?);
        }
        catalog.save(directory, &path)?;
    }
    Ok(plan.report(false, true))
}

const CAPACITY_MESSAGE: &str = "too many packages for the complete upgrade; keep the current catalog or use a separate local configuration";

struct Upgrade {
    entries: Vec<Value>,
    additions: Vec<usize>,
}

impl Upgrade {
    fn plan(catalog: &Catalog, official: &[Entry], consent: Option<&Consent>) -> Result<Self> {
        let mut entries = Vec::new();
        let mut additions = Vec::new();
        for (index, candidate) in official.iter().enumerate() {
            let baseline = consent.and_then(|consent| {
                consent
                    .baselines
                    .iter()
                    .find(|base| base.id == candidate.id)
            });
            let (equal, reason) = eligibility(catalog, candidate, consent, baseline)?;
            let eligible = reason.is_none();
            let installed = catalog.entries.iter().any(|entry| {
                entry.id == candidate.id
                    && entry.version == candidate.version
                    && entry.digest == candidate.digest
            });
            let status = if installed {
                "installed_already"
            } else if eligible {
                additions.push(index);
                "eligible"
            } else {
                "skipped"
            };
            entries.push(json!({
                "id": candidate.id,
                "old_version": baseline.map(|base| &base.version),
                "old_digest": baseline.map(|base| &base.digest),
                "new_version": candidate.version,
                "digest": candidate.digest,
                "contract_equal": equal,
                "consent_eligible": eligible,
                "status": status,
                "reason": reason,
            }));
        }
        Ok(Self { entries, additions })
    }

    fn report(mut self, preview: bool, fits: bool) -> Value {
        for index in self.additions {
            if !fits {
                self.entries[index]["status"] = json!("skipped");
                self.entries[index]["reason"] = json!(CAPACITY_MESSAGE);
            } else if !preview {
                self.entries[index]["status"] = json!("installed");
            }
        }
        json!({ "preview": preview, "entries": self.entries })
    }
}

fn eligibility(
    catalog: &Catalog,
    candidate: &Entry,
    consent: Option<&Consent>,
    baseline: Option<&Baseline>,
) -> Result<(Option<bool>, Option<&'static str>)> {
    let disabled = match consent.map(|record| record.status) {
        None => {
            Some("consent absent; use tix workflow catalog consent enable to approve this bundle")
        }
        Some(Status::Declined) => {
            Some("consent declined; use tix workflow catalog consent enable to change it")
        }
        Some(Status::Revoked) => {
            Some("consent revoked; use tix workflow catalog consent enable to change it")
        }
        Some(Status::Enabled) => None,
    };
    if let Some(reason) = disabled {
        return Ok((None, Some(reason)));
    }
    let Some(base) = baseline else {
        return Ok((
            None,
            Some("new workflow IRI; review this bundle and use catalog install and consent enable"),
        ));
    };
    if base.engine_version != WORKFLOW_ENGINE_VERSION
        || base.vocabulary != WORKFLOW_VOCABULARY
        || candidate.engine_version != base.engine_version
        || candidate.vocabulary != base.vocabulary
    {
        return Ok((
            None,
            Some(
                "unsupported consent baseline engine or vocabulary; review this bundle before giving fresh consent",
            ),
        ));
    }
    let Some(installed) = catalog.entries.iter().find(|entry| {
        entry.id == base.id
            && entry.version == base.version
            && entry.digest == base.digest
            && entry.engine_version == base.engine_version
            && entry.vocabulary == base.vocabulary
            && entry.provenance == OFFICIAL
    }) else {
        return Ok((
            None,
            Some(
                "exact consent baseline unavailable; restore it or review and install this bundle explicitly",
            ),
        ));
    };
    let equal = parse_source(&installed.source)?.contract_digest()
        == parse_source(&candidate.source)?.contract_digest();
    Ok((Some(equal), (!equal).then_some(
        "workflow contract changed; review this bundle and use catalog install and consent enable",
    )))
}

fn offer(
    directory: &Path,
    official: &[Entry],
    interactive: bool,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<()> {
    if !interactive || Consent::read(directory)?.is_some() {
        return Ok(());
    }
    writeln!(
        output,
        "Allow local compatible workflow updates from {PUBLISHER} ({SOURCE})?"
    )
    .map_err(failure)?;
    for entry in official {
        writeln!(
            output,
            "  {} {} (SHA-256 {})",
            entry.id, entry.version, entry.digest
        )
        .map_err(failure)?;
    }
    write!(output, "Only version changes with an identical workflow contract qualify. Updates install packages for future local selection. Project activation and changing existing selections or pins require separate action. Enable updates? [y/N] ")
        .and_then(|()| output.flush()).map_err(failure)?;
    let mut answer = Vec::new();
    input
        .take(64)
        .read_until(b'\n', &mut answer)
        .map_err(failure)?;
    if !answer.ends_with(b"\n") {
        return Ok(());
    }
    let status = match std::str::from_utf8(&answer)
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "yes" | "y" if answer.len() < 64 => Status::Enabled,
        "no" | "n" if answer.len() < 64 => Status::Declined,
        _ => return Ok(()),
    };
    let _lock = lock_consent(directory)?;
    // An explicit consent action may have completed while the prompt was open.
    if Consent::read(directory)?.is_none() {
        match status {
            Status::Enabled => Consent::enabled(official),
            _ => Consent::new(status, Vec::new()),
        }
        .save(directory)?;
    }
    Ok(())
}

pub(crate) fn after_local_init(directory: &Path) -> Result<()> {
    if io::stdin().is_terminal() && io::stderr().is_terminal() {
        offer(
            directory,
            &bundled_entries()?,
            true,
            &mut io::stdin().lock(),
            &mut io::stderr().lock(),
        )?;
    }
    apply_automatic_update(directory, true)
}

pub(crate) fn on_cli_use() {
    let Some(client) = init::client_path() else {
        return;
    };
    let directory = client.parent().expect("client path has a directory");
    if let Err((_, error)) = apply_automatic_update(directory, false) {
        eprintln!("Warning: workflow catalog update: {error}");
    }
}

fn apply_automatic_update(directory: &Path, report_skips: bool) -> Result<()> {
    if Consent::read(directory)?.is_some_and(|consent| consent.status == Status::Enabled) {
        let official = bundled_entries()?;
        // Metadata is sufficient when no installation is needed. Upgrade
        // validates all retained source bytes before it can replace the catalog.
        if Catalog::read_record(&directory.join(NAME))?.is_some_and(|catalog| {
            official.iter().all(|candidate| {
                catalog.entries.iter().any(|entry| {
                    entry.id == candidate.id
                        && entry.version == candidate.version
                        && entry.digest == candidate.digest
                })
            })
        }) {
            return Ok(());
        }
        let report = upgrade_with(directory, &official, false)?;
        if !report_skips {
            return Ok(());
        }
        for entry in report["entries"]
            .as_array()
            .expect("upgrade report entries")
        {
            if entry["status"] == "skipped" {
                eprintln!(
                    "Warning: workflow catalog: {}: {}",
                    entry["id"].as_str().unwrap_or_default(),
                    entry["reason"].as_str().unwrap_or_default()
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "consent_tests.rs"]
mod tests;
