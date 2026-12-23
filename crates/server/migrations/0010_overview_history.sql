-- Overview-only telemetry, deliberately separate from credentials/configuration.
CREATE TABLE overview_host_history (
    sampled_at INTEGER PRIMARY KEY NOT NULL,
    sample TEXT NOT NULL CHECK(length(sample) <= 4096)
);
CREATE TABLE overview_xray_history (
    sampled_at INTEGER PRIMARY KEY NOT NULL,
    sample TEXT NOT NULL CHECK(length(sample) <= 4096)
);
