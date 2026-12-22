CREATE TABLE xray_network_policy (
    slot INTEGER PRIMARY KEY NOT NULL CHECK(slot = 1),
    policy TEXT NOT NULL CHECK(length(policy) <= 32768)
);
