CREATE TABLE IF NOT EXISTS devices (
    id UUID PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS device_keys (
    device_id UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key_id TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    status TEXT NOT NULL DEFAULT 'active', -- active, rotated, revoked
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (device_id, key_id)
);

CREATE TABLE IF NOT EXISTS device_seq (
    device_id UUID PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    last_seq BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS events (
    server_seq BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    device_id UUID NOT NULL REFERENCES devices(id),
    key_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL,
    type TEXT NOT NULL,
    payload JSONB NOT NULL,
    envelope_bytes BYTEA NOT NULL,
    signature TEXT NOT NULL,
    prev_hash BYTEA,
    hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, seq)
);
CREATE INDEX IF NOT EXISTS events_device_seq_idx ON events(device_id, server_seq);
