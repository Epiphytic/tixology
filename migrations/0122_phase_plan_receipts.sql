CREATE TABLE phase_plan_receipts (
    principal TEXT NOT NULL,
    operation_key TEXT NOT NULL,
    input_digest TEXT NOT NULL,
    response TEXT NOT NULL,
    PRIMARY KEY (principal, operation_key)
);
