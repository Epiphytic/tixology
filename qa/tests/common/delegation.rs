use serde_json::{Value, json};

pub fn exercise(
    principal: impl Fn(u8) -> String,
    check: impl Fn(u8, &str, &str, Option<Value>, u16),
) {
    check(
        1,
        "POST",
        "/grants",
        Some(
            json!({"id":"child","parent_id":"root-task","recipient":principal(2),"branch":"/task/parser/","actions":["read","write"]}),
        ),
        201,
    );
    check(
        2,
        "POST",
        "/grants",
        Some(
            json!({"id":"broad","parent_id":"child","recipient":principal(3),"branch":"/task/","actions":["read"]}),
        ),
        403,
    );
    check(
        2,
        "POST",
        "/grants",
        Some(
            json!({"id":"grandchild","parent_id":"child","recipient":principal(3),"branch":"/task/parser/csv/","actions":["read","write"]}),
        ),
        201,
    );
    check(
        3,
        "POST",
        "/nodes",
        Some(json!({"id":"csv","path":"/task/parser/csv/","title":"Parse CSV"})),
        201,
    );
    check(
        3,
        "POST",
        "/nodes",
        Some(json!({"id":"sibling","path":"/task/parser2/","title":"Sibling"})),
        403,
    );
    check(1, "POST", "/grants/child/revoke", None, 200);
    check(3, "GET", "/nodes/csv", None, 404);
    check(1, "GET", "/nodes/csv", None, 200);
}
