CREATE TABLE managed_claim_admission (
    owner TEXT NOT NULL,
    operation TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    assigned INTEGER NOT NULL CHECK (assigned IN (0,1)),
    PRIMARY KEY (owner, operation)
) STRICT;
CREATE INDEX managed_claim_admission_expiry ON managed_claim_admission(expires_at);
CREATE INDEX managed_claim_admission_capacity ON managed_claim_admission(owner, assigned);
