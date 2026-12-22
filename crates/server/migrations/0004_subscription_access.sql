CREATE TABLE subscription_access (
    group_id TEXT PRIMARY KEY NOT NULL REFERENCES saved_subscriptions(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    origin TEXT NOT NULL CHECK(length(origin) BETWEEN 1 AND 512),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=604800)
);
