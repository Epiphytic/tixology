use tixology_domain::{
    Failure,
    ticket_ci_upload::{self, Stored, Upload},
};
use tixology_ticket_archive::{ci_log::RunScope, r2::RunLogBucket};
use worker::Env;

use crate::archive::ci_upload_storage;

pub(super) async fn write(
    env: &Env,
    scope: &RunScope,
    summary_limit: usize,
    upload: Upload,
) -> Result<Stored, Failure> {
    let unavailable = tixology_domain::ticket_ci_read::unavailable;
    if let ticket_ci_upload::Command::Replay(value) = upload.command {
        return Ok(Stored::Replay(value));
    }
    let (bucket, keys) = ci_upload_storage(env, upload.key_version).ok_or_else(unavailable)?;
    let store = RunLogBucket::new(&bucket, scope.clone()).map_err(|_| unavailable())?;
    ticket_ci_upload::write(&store, &keys, scope, summary_limit, upload).await
}
