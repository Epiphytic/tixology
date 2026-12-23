use rusqlite::Connection;
use std::path::Path;
use tixology_domain::{Request, workspace_uploads as uploads};
use tixology_ticket_archive::objects::ObjectStore;

use super::{Archive, VERSION, ready};
use crate::store::{Store, StoreResult};

impl Archive {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream(
        &self,
        host: &Store,
        connection: &mut Connection,
        path: &Path,
        project: &str,
        origin: &str,
        mut request: Request,
        expiry: Option<i64>,
    ) -> StoreResult<uploads::Output> {
        macro_rules! require {
            ($result:expr) => {
                match $result {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                }
            };
        }
        let limits = require!(
            uploads::Limits::configured(|name| std::env::var(name).ok())
                .ok_or_else(uploads::unavailable)
        );
        // Own the routing inputs while request.now is refreshed for each phase.
        let method = request.method.clone();
        let target = request.route.clone();
        let route = require!(uploads::route(&method, &target).ok_or_else(uploads::unavailable));
        let write = !matches!(
            route,
            uploads::Route::Read(..) | uploads::Route::Quota | uploads::Route::Status(..)
        );
        let prepared =
            require!(
                host.ci_transaction(connection, path, project, write, |db, now| {
                    request.now = now / 1_000_000;
                    let context =
                        uploads::Context::new(db, &request, project, origin, now, expiry)?;
                    uploads::prepare(
                        &context,
                        &route,
                        limits,
                        || Ok(VERSION),
                        |session, chunk| {
                            self.keys
                                .reference(&chunk.record(session)?)
                                .map_err(|_| uploads::unavailable())
                        },
                    )
                })?
            );
        if let uploads::Prepared::Immediate(value) = prepared {
            return Ok(Ok(uploads::Output::Metadata(value)));
        }
        let store = self.directory.uploads();
        let archived = ready(uploads::archive(
            &store,
            &self.keys,
            prepared,
            &request.body,
        ))
        .and_then(|result| result);
        host.ci_transaction(connection, path, project, write, |db, now| {
            request.now = now / 1_000_000;
            let context = uploads::Context::new(db, &request, project, origin, now, expiry)?;
            context.authorize(&route)?;
            uploads::finish(&context, archived?)
        })
    }

    pub(crate) fn delete_upload(&self, key: &str) -> bool {
        ready(self.directory.uploads().delete(key)).is_ok_and(|result| result.is_ok())
    }
}
