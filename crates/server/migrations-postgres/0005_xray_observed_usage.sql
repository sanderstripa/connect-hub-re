CREATE TABLE xray_observed_usage (
    client_id TEXT PRIMARY KEY NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    generation TEXT NOT NULL CHECK(length(generation) = 36),
    uplink_total BIGINT CHECK(uplink_total >= 0),
    downlink_total BIGINT CHECK(downlink_total >= 0),
    uplink_last BIGINT CHECK(uplink_last IS NULL OR (uplink_total IS NOT NULL AND uplink_last >= 0 AND uplink_last <= uplink_total)),
    downlink_last BIGINT CHECK(downlink_last IS NULL OR (downlink_total IS NOT NULL AND downlink_last >= 0 AND downlink_last <= downlink_total)),
    sampled_at BIGINT NOT NULL CHECK(sampled_at >= 0),
    CHECK(uplink_total IS NOT NULL OR downlink_total IS NOT NULL)
);
