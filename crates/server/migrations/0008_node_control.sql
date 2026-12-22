CREATE TABLE node_control (
    node_id TEXT PRIMARY KEY NOT NULL REFERENCES network_nodes(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
    origin TEXT NOT NULL CHECK(length(origin) BETWEEN 1 AND 512),
    engine TEXT NOT NULL CHECK(engine IN ('xray','private-tunnel')),
    allow_changes INTEGER NOT NULL CHECK(allow_changes IN (0,1)),
    issued_at INTEGER NOT NULL CHECK(issued_at>=0),
    expires_at INTEGER NOT NULL CHECK(expires_at>issued_at AND expires_at-issued_at<=2592000),
    last_poll INTEGER CHECK(last_poll IS NULL OR last_poll>=issued_at),
    job_id TEXT,
    job_action TEXT CHECK(job_action IS NULL OR job_action IN ('status','start','stop','restart')),
    job_deadline INTEGER,
    claimed_at INTEGER,
    completed_at INTEGER,
    result TEXT CHECK(result IS NULL OR length(result)<=1024),
    CHECK((job_id IS NULL AND job_action IS NULL AND job_deadline IS NULL AND claimed_at IS NULL AND completed_at IS NULL AND result IS NULL)
        OR (job_id IS NOT NULL AND job_action IS NOT NULL AND job_deadline IS NOT NULL AND job_deadline<=expires_at
            AND ((completed_at IS NULL AND result IS NULL) OR (completed_at IS NOT NULL AND result IS NOT NULL AND claimed_at IS NOT NULL))))
);
