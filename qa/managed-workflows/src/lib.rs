use tixology_workflow::managed_workflows::{
    ReplayCheckpoint, ReplayVector, checkpoint_vector, resume_vector,
};

pub mod signed_service;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn checkpoint(input: &[u8]) -> Result<String> {
    let vectors: Vec<ReplayVector> = serde_json::from_slice(input)?;
    let saved = vectors
        .into_iter()
        .map(|vector| checkpoint_vector(&vector).map(|checkpoint| (vector, checkpoint)))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(serde_json::to_string(&saved)?)
}

pub fn resume(input: &[u8]) -> Result<String> {
    let saved: Vec<(ReplayVector, ReplayCheckpoint)> = serde_json::from_slice(input)?;
    let reports = saved
        .into_iter()
        .map(|(vector, checkpoint)| resume_vector(&vector, checkpoint))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(serde_json::to_string(&reports)?)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use worker::{Context, Env, Method, Request, Response, Result, event};

    #[event(fetch)]
    async fn fetch(mut request: Request, env: Env, _: Context) -> Result<Response> {
        let path = request.path();
        let signed = path.starts_with("/signed-");
        let id: i32 = if signed { 2 } else { 1 };
        match (request.method(), path.as_str()) {
            (Method::Post, "/ready") => Response::ok("ready"),
            (Method::Post, "/checkpoint" | "/signed-checkpoint") => {
                let input = request.bytes().await?;
                let checkpoint = if signed {
                    super::signed_service::checkpoint
                } else {
                    super::checkpoint
                };
                let saved = checkpoint(&input).map_err(|error| error.to_string())?;
                let db = env.d1("REPLAY")?;
                db.exec("CREATE TABLE IF NOT EXISTS replay (id INTEGER PRIMARY KEY, checkpoint TEXT NOT NULL)")
                    .await?;
                db.prepare("INSERT INTO replay VALUES (?, ?)")
                    .bind(&[id.into(), saved.as_str().into()])?
                    .run()
                    .await?;
                Response::ok(saved)
            }
            (Method::Post, "/resume" | "/signed-resume") => {
                let db = env.d1("REPLAY")?;
                let restored: String = db
                    .prepare("SELECT checkpoint FROM replay WHERE id = ?")
                    .bind(&[id.into()])?
                    .first(Some("checkpoint"))
                    .await?
                    .ok_or("missing replay checkpoint")?;
                let resume = if signed {
                    super::signed_service::resume
                } else {
                    super::resume
                };
                let report = resume(restored.as_bytes()).map_err(|error| error.to_string())?;
                Response::ok(report)
            }
            _ => Response::error("unknown fixture action", 404),
        }
    }
}
