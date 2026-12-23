CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    account TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login')),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS passkey_challenges_expiry ON passkey_challenges(expires_at);
CREATE TABLE IF NOT EXISTS passkey_credentials (
    id TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    account TEXT NOT NULL,
    credential TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS passkey_credentials_account ON passkey_credentials(origin, account);
CREATE INDEX IF NOT EXISTS passkey_credentials_lifetime_account ON passkey_credentials(account);
CREATE TABLE IF NOT EXISTS passkey_sessions (
    token_digest TEXT PRIMARY KEY,
    origin TEXT NOT NULL,
    account TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS passkey_sessions_expiry ON passkey_sessions(expires_at);
CREATE TABLE IF NOT EXISTS passkey_ceremony_limits (
    bucket TEXT NOT NULL,
    purpose TEXT NOT NULL,
    window INTEGER NOT NULL,
    issued INTEGER NOT NULL,
    PRIMARY KEY(bucket, purpose, window)
);
CREATE INDEX IF NOT EXISTS passkey_ceremony_limits_window ON passkey_ceremony_limits(window);
CREATE INDEX IF NOT EXISTS passkey_challenges_purpose ON passkey_challenges(purpose);
CREATE INDEX IF NOT EXISTS passkey_sessions_account ON passkey_sessions(origin, account);
