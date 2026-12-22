CREATE TABLE saved_subscriptions (
    slot INTEGER PRIMARY KEY NOT NULL CHECK (slot BETWEEN 1 AND 256),
    id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    entries TEXT NOT NULL CHECK (length(entries) <= 8192 AND json_valid(entries) AND json_type(entries) = 'array')
);
