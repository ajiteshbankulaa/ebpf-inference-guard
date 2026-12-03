CREATE TABLE blocklist (
    id BIGSERIAL PRIMARY KEY,
    ip_address INET NOT NULL UNIQUE,
    reason TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ
);

CREATE TABLE telemetry_batches (id UUID PRIMARY KEY);

CREATE TABLE traffic_windows (
    id BIGSERIAL PRIMARY KEY,
    agent_id TEXT NOT NULL,
    source_ip INET NOT NULL,
    pps DOUBLE PRECISION NOT NULL,
    syn_ratio DOUBLE PRECISION NOT NULL,
    mean_packet_bytes DOUBLE PRECISION NOT NULL,
    iat_cv DOUBLE PRECISION NOT NULL,
    sample_count INTEGER NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX ON traffic_windows (recorded_at);
CREATE INDEX ON traffic_windows (source_ip, recorded_at);
