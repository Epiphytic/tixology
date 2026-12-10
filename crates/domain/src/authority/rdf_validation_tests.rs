use rusqlite::{Connection, params_from_iter, types::ValueRef};
use serde_json::Map;

use crate::{MIGRATIONS, PoolEvidence, Request};

use super::*;

pub(crate) struct Sqlite(pub(crate) Connection);

impl Db for Sqlite {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let args = args.iter().map(|value| match value {
            Value::String(value) => rusqlite::types::Value::Text(value.clone()),
            Value::Number(value) => rusqlite::types::Value::Integer(value.as_i64().unwrap()),
            Value::Null => rusqlite::types::Value::Null,
            _ => panic!("unsupported argument {value}"),
        });
        let mut statement = self.0.prepare(sql).map_err(|error| error.to_string())?;
        let columns = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        statement
            .query_map(params_from_iter(args), |row| {
                let mut value = Map::new();
                for (index, name) in columns.iter().enumerate() {
                    let cell = match row.get_ref(index)? {
                        ValueRef::Null => Value::Null,
                        ValueRef::Integer(value) => json!(value),
                        ValueRef::Text(value) => json!(std::str::from_utf8(value).unwrap()),
                        _ => panic!("unsupported result cell"),
                    };
                    value.insert(name.clone(), cell);
                }
                Ok(Value::Object(value))
            })
            .and_then(|rows| rows.collect())
            .map_err(|error| error.to_string())
    }
}

#[test]
fn earliest_credential_or_grant_expiry_caps_rdf_validation() {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    for migration in MIGRATIONS {
        db.0.execute_batch(migration).unwrap();
    }
    db.0.execute_batch(
        "INSERT INTO grants
             (id, parent_id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth)
         VALUES
             ('root', NULL, 'issuer', 'administrator', 'spec', '/spec/', 3, 30, 1, 1),
             ('projected', NULL, 'issuer', 'projected-author', 'spec', '/spec/', 3, NULL, 1, 1),
             ('writer', 'projected', 'issuer', 'actor', 'spec', '/spec/source/', 2, 80, 0, 2),
             ('pool', 'projected', 'issuer', 'pool:fixture', 'spec', '/spec/ref/', 1, 80, 0, 2),
             ('reader', NULL, 'issuer', 'actor', 'spec', '/spec/another/', 1, NULL, 0, 1);
         INSERT INTO projected_grant_parents(grant_id, parent_id) VALUES('projected', 'root');
         INSERT INTO pool_bindings (id, recipient, kind, issuer, audience, claim, value)
         VALUES ('only-pool', 'pool:fixture', 'spiffe', 'fixture.test', '', '', 'spiffe://fixture.test/member');",
    )
    .unwrap();
    let mut request = Request {
        method: "POST".into(),
        route: "/imports/rdf-stage/fixture/advance".into(),
        body: vec![],
        principal: "actor".into(),
        event_id: String::new(),
        valid_until: 99,
        now: 10,
        operator: "issuer".into(),
    };
    let mut deadline = i64::MAX;
    let op = Operation::new(&db, &request, "fixture", 0);
    assert!(
        op.check_rdf_validation_permission("spec", "/spec/another/", READ, false, &mut deadline)
            .unwrap()
    );
    assert_eq!(deadline, i64::MAX);
    assert!(
        op.check_rdf_validation_permission("spec", "/spec/source/", WRITE, false, &mut deadline)
            .unwrap()
    );
    assert_eq!(deadline, 30);

    request.principal = format!("spiffe:{}", "a".repeat(64));
    let mut op = Operation::new(&db, &request, "fixture", 0);
    let evidence = PoolEvidence::Spiffe {
        id: "spiffe://fixture.test/member".into(),
    };
    op.evidence = Some(&evidence);
    deadline = i64::MAX;
    assert!(
        op.check_rdf_validation_permission("spec", "/spec/ref/", READ, false, &mut deadline)
            .unwrap()
    );
    assert_eq!(deadline, 30);
    assert!(
        !op.check_rdf_validation_permission("spec", "/spec/ref/", WRITE, false, &mut deadline)
            .unwrap()
    );
}
