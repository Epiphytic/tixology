ALTER TABLE task_claim_acquisitions ADD COLUMN exact_operation_id TEXT;
ALTER TABLE task_claim_acquisitions ADD COLUMN exact_request_digest TEXT;

CREATE UNIQUE INDEX task_claim_exact_operations
    ON task_claim_acquisitions (owner, exact_operation_id)
    WHERE exact_operation_id IS NOT NULL;
