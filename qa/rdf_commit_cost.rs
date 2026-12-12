// Built as a disposable domain example by rdf_commit_cost.py.
use rusqlite::{
    Connection, ffi, params_from_iter,
    types::{Value as SqlValue, ValueRef},
};
use serde_json::{Map, Value, json};
use std::cell::Cell;
use tixology_domain::{Db, Request, dispatch_authenticated_project};
include!("adapter.rs");

#[derive(Default)]
struct Counters {
    visits: Cell<i64>,
    schema: Cell<i64>,
    steps: Cell<i64>,
}

struct Meter<'a>(&'a Connection, &'a Counters);

impl Db for Meter<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let rows = Sqlite(self.0).query(sql, args)?;
        let mut steps = 0_i64;
        let mut visits = 0_i64;
        // SAFETY: the adapter has released its statement into this thread's
        // connection cache. No prepares or finalizations during iteration.
        // NVISIT writes a single sqlite3_int64 for each valid loop index.
        unsafe {
            let db = self.0.handle();
            let mut stmt = ffi::sqlite3_next_stmt(db, std::ptr::null_mut());
            while !stmt.is_null() {
                let n = ffi::sqlite3_stmt_status(stmt, ffi::SQLITE_STMTSTATUS_VM_STEP, 1);
                if n < 0 {
                    return Err("VM counter overflow".into());
                }
                steps += i64::from(n);
                for i in 0.. {
                    let mut count = 0_i64;
                    if ffi::sqlite3_stmt_scanstatus(
                        stmt,
                        i,
                        ffi::SQLITE_SCANSTAT_NVISIT,
                        (&raw mut count).cast(),
                    ) != 0
                    {
                        break;
                    }
                    if count < 0 {
                        return Err("missing scan counter".into());
                    }
                    if count > 0 {
                        // NAME returns a borrowed NUL-terminated string valid until reset.
                        let mut name: *const std::ffi::c_char = std::ptr::null();
                        if ffi::sqlite3_stmt_scanstatus(
                            stmt,
                            i,
                            ffi::SQLITE_SCANSTAT_NAME,
                            (&raw mut name).cast(),
                        ) != 0
                            || name.is_null()
                        {
                            return Err("missing scan name".into());
                        }
                        if std::ffi::CStr::from_ptr(name) == c"sqlite_schema" {
                            self.1.schema.set(self.1.schema.get() + count);
                        }
                    }
                    visits += count;
                }
                ffi::sqlite3_stmt_scanstatus_reset(stmt);
                stmt = ffi::sqlite3_next_stmt(db, stmt);
            }
        }
        if steps == 0 {
            return Err("missing VM counter".into());
        }
        self.1.visits.set(self.1.visits.get() + visits);
        self.1.steps.set(self.1.steps.get() + steps);
        Ok(rows)
    }
}

fn calibration() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE probe(x); INSERT INTO probe VALUES(1),(2),(3);")
        .unwrap();
    let counters = Counters::default();
    for i in 1..=2 {
        Meter(&db, &counters)
            .query("SELECT x FROM probe", &[])
            .unwrap();
        assert_eq!(counters.visits.get(), 3 * i);
    }
    db.execute_batch(
        "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<1000)
        INSERT INTO probe SELECT x FROM n",
    )
    .unwrap();
    let growth = Counters::default();
    Meter(&db, &growth)
        .query("SELECT x FROM probe", &[])
        .unwrap();
    assert_eq!(growth.visits.get(), 1003);
    assert!(growth.steps.get() > counters.steps.get());
}

fn replay() -> Result<Value, &'static str> {
    let args: Value = serde_json::from_reader(std::io::stdin()).map_err(|_| "invalid input")?;
    let text = |key: &str| args[key].as_str().ok_or("missing input");
    let now = args["now"].as_i64().ok_or("missing publication time")?;
    let request = Request {
        method: "POST".into(),
        route: text("route")?.into(),
        body: b"{}".to_vec(),
        principal: text("actor")?.into(),
        operator: text("actor")?.into(),
        event_id: text("event")?.into(),
        valid_until: args["deadline"].as_i64().ok_or("no expiry")?,
        now,
    };
    let mut db = Connection::open("snapshot.sqlite").map_err(|_| "open failed")?;
    db.pragma_update(None, "foreign_keys", true)
        .map_err(|_| "foreign keys")?;
    let before = db.total_changes();
    let counters = Counters::default();
    let tx = db.transaction().map_err(|_| "transaction failed")?;
    let reply = dispatch_authenticated_project(
        &Meter(&tx, &counters),
        &request,
        text("project")?,
        now * 1_000_000,
        None,
        None,
        "nostr",
        None,
    )
    .map_err(|_| "replay failed")?;
    if reply.status != 200 || reply.body != args["receipt"] {
        return Err("receipt mismatch");
    }
    tx.commit().map_err(|_| "commit failed")?;
    Ok(
        json!({"row_visits": counters.visits.get(), "schema_visits": counters.schema.get(), "vm_steps": counters.steps.get(),
        "total_changes": db.total_changes() - before}),
    )
}

fn main() -> Result<(), &'static str> {
    calibration();
    println!("{}", replay()?);
    Ok(())
}
