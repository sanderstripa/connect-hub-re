CREATE TABLE subscription_access_next (
    group_id TEXT PRIMARY KEY NOT NULL REFERENCES saved_subscriptions(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    origin TEXT NOT NULL CHECK(length(origin) BETWEEN 1 AND 512),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=31536000)
);
INSERT INTO subscription_access_next SELECT * FROM subscription_access;
DROP TABLE subscription_access;
ALTER TABLE subscription_access_next RENAME TO subscription_access;
CREATE TABLE integration_tokens (
    slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 1 AND 64),
    id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL UNIQUE CHECK(length(name) BETWEEN 1 AND 80),
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    enabled BOOLEAN NOT NULL DEFAULT TRUE
);
