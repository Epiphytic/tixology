use tixology_domain::ticket_ci_read;
use worker::{Response, Result, SqlStorage, js_sys};

use crate::{
    AuthenticatedRequest, AuthoritySnapshot, Project, Sqlite, archive, error_response,
    failure_response, unix_seconds,
};

/// Perform cold reads outside the project order lock. Return bytes only after
/// the same pointer and current reader grants have been checked again.
pub(super) async fn logs(
    project: &Project,
    input: &AuthenticatedRequest,
    sql: &SqlStorage,
    snapshot: &AuthoritySnapshot,
    mut events: Vec<tixology_domain::WatchEvent>,
    order: futures_util::lock::MutexGuard<'_, ()>,
) -> Result<Response> {
    let db = Sqlite(sql);
    let authorize = |snapshot: &AuthoritySnapshot| {
        let now = js_sys::Date::now() as i64 * 1_000;
        snapshot.reconcile(&db, now / 1_000_000)?;
        ticket_ci_read::prepare(
            &db,
            &input.to_domain(now / 1_000_000),
            &input.project,
            now,
            input.credential_expires_at,
        )
    };
    let pointer = match authorize(snapshot) {
        Ok(pointer) => pointer,
        Err(error) => return failure_response(error),
    };
    if !events.is_empty() {
        project.publish(&events).await;
        events.clear();
    }
    drop(order);
    let output = archive::read_ci_log_page(&project.env, &pointer, unix_seconds() as u64).await;
    let _order = project.transaction_order.lock().await;
    let fresh = match project.current_deployment(sql, &input.project).await {
        Ok(snapshot) => snapshot,
        Err(error) => return error.response(),
    };
    let (fresh, events) = project.persist_authority(fresh).await?;
    if matches!(fresh, AuthoritySnapshot::Pending) {
        return error_response("deployment authority synchronization pending", 503);
    }
    match authorize(&fresh) {
        Ok(current) if current == pointer => {}
        Ok(_) => return failure_response(ticket_ci_read::unavailable()),
        Err(error) => return failure_response(error),
    }
    project.publish(&events).await;
    let Some(output) = output else {
        return failure_response(ticket_ci_read::unavailable());
    };
    let response = Response::from_json(&output)?;
    response
        .headers()
        .set("Cache-Control", "private, no-store")?;
    Ok(response)
}
