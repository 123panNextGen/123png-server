-- 0005_multipart_uploads.sql: resumable multipart upload sessions.
--
-- Part payloads live on the blob filesystem under tmp/uploads/<session-id>/.
-- Metadata is tracked in PostgreSQL so a client can resume after reconnecting
-- and any instance can complete the upload. Sessions and parts are removed by
-- GC once they expire.

CREATE TABLE upload_sessions (
    id           uuid PRIMARY KEY,
    owner_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text NOT NULL,
    content_type text NOT NULL,
    size_bytes   bigint NOT NULL,
    part_size    bigint NOT NULL,
    hash         bytea,
    status       text NOT NULL DEFAULT 'active',
    file_id      uuid,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    completed_at timestamptz,
    CONSTRAINT uploads_size_positive CHECK (size_bytes > 0),
    CONSTRAINT uploads_part_size_positive CHECK (part_size > 0),
    CONSTRAINT uploads_status_valid CHECK (status IN ('active', 'completing', 'completed', 'aborted')),
    CONSTRAINT uploads_hash_len CHECK (hash IS NULL OR octet_length(hash) = 32)
);

CREATE INDEX upload_sessions_owner_idx ON upload_sessions (owner_id, status, created_at DESC);
CREATE INDEX upload_sessions_expiry_idx ON upload_sessions (expires_at);

CREATE TABLE upload_parts (
    upload_id   uuid NOT NULL REFERENCES upload_sessions (id) ON DELETE CASCADE,
    part_number integer NOT NULL,
    size_bytes  bigint NOT NULL,
    hash        bytea NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (upload_id, part_number),
    CONSTRAINT upload_parts_number_valid CHECK (part_number BETWEEN 1 AND 10000),
    CONSTRAINT upload_parts_size_valid CHECK (size_bytes >= 0),
    CONSTRAINT upload_parts_hash_len CHECK (octet_length(hash) = 32)
);
