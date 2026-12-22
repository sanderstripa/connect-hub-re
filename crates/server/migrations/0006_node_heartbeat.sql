CREATE TABLE node_heartbeat (
    node_id TEXT PRIMARY KEY NOT NULL REFERENCES network_nodes(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    origin TEXT NOT NULL CHECK(length(origin) BETWEEN 1 AND 512),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=2592000),
    received_at INTEGER CHECK(received_at IS NULL OR received_at>=issued_at),
    payload TEXT CHECK(payload IS NULL OR length(payload)<=2048),
    CHECK((received_at IS NULL AND payload IS NULL) OR (received_at IS NOT NULL AND payload IS NOT NULL))
);
