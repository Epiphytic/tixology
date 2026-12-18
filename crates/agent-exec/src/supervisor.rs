use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    Error, Result,
    ledger::{Completed, Detail, Ledger, Record},
    policy::{Definition, Request, Selection, hex_id},
};

pub(crate) trait Runtime {
    fn check(&self) -> Result<()>;
    fn create(
        &self,
        record: &Record,
        definition: &Definition,
        selection: Selection<'_>,
        cancelled: &AtomicBool,
    ) -> Result<String>;
    fn run(
        &self,
        record: &Record,
        definition: &Definition,
        cancelled: &AtomicBool,
    ) -> Result<Completed>;
    fn cleanup(&self, record: &Record) -> Result<()>;
}

pub(crate) fn execute(
    runtime: &impl Runtime,
    ledger: &Ledger,
    request: &Request,
    definition: &Definition,
    uid: u32,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(&'static str) -> Result<()>,
) -> Result<Completed> {
    let selection = definition.select(request)?;
    runtime.check()?;
    let mut record = ledger.reserve(request, uid)?;
    let work = (|| {
        progress("reserved")?;
        if cancelled.load(Ordering::Acquire) {
            return Ok(Completed::unknown(Detail::Interrupted));
        }
        let cid = runtime.create(&record, definition, selection, cancelled)?;
        if !hex_id(&cid) {
            return Err(Error("invalid runtime container ID"));
        }
        record.cid = Some(cid);
        ledger.persist(&record)?;
        progress("created")?;
        if cancelled.load(Ordering::Acquire) {
            return Ok(Completed::unknown(Detail::Interrupted));
        }
        progress("running")?;
        runtime.run(&record, definition, cancelled)
    })();
    let result = work.unwrap_or_else(|_| {
        let detail = if cancelled.load(Ordering::Acquire) {
            Detail::Interrupted
        } else {
            Detail::RuntimeUncertain
        };
        Completed::unknown(detail)
    });
    record.capture = result.capture;
    let result = if runtime.cleanup(&record).is_ok() {
        record.completed = Some(result);
        result
    } else {
        // Preserve capture even when no definitive result can be committed.
        Completed::unknown(Detail::CleanupUncertain)
    };
    if ledger.persist(&record).is_err() {
        return Ok(Completed::unknown(Detail::RuntimeUncertain));
    }
    Ok(result)
}

pub(crate) fn recover(
    runtime: &impl Runtime,
    ledger: &Ledger,
    request: &Request,
    uid: u32,
) -> Result<Completed> {
    let record = ledger.recover(request, uid)?;
    if runtime
        .check()
        .and_then(|()| runtime.cleanup(&record))
        .is_err()
    {
        return Ok(Completed::unknown(Detail::CleanupUncertain));
    }
    Ok(record
        .completed
        .unwrap_or_else(|| Completed::unknown(Detail::RecoveredWithoutResult)))
}
