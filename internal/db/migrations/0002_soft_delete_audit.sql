-- 0002_soft_delete_audit.sql: recycle bin, audit log and quota support.

ALTER TABLE files ADD COLUMN deleted_at timestamptz;

CREATE INDEX files_owner_active_idx ON files (owner_id, created_at DESC, id DESC) WHERE deleted_at IS NULL;
CREATE INDEX files_deleted_at_idx ON files (deleted_at) WHERE deleted_at IS NOT NULL;
CREATE INDEX files_blob_hash_active_idx ON files (blob_hash) WHERE deleted_at IS NULL;

CREATE TABLE audit_events (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at   timestamptz NOT NULL DEFAULT now(),
    actor_key_id uuid,
    action       text NOT NULL,
    outcome      text NOT NULL DEFAULT 'success',
    file_id      uuid,
    blob_hash    bytea,
    size_bytes   bigint NOT NULL DEFAULT 0,
    request_id   text,
    remote_addr  text,
    details      jsonb,
    CONSTRAINT audit_action_len CHECK (char_length(action) BETWEEN 1 AND 64),
    CONSTRAINT audit_outcome_len CHECK (char_length(outcome) BETWEEN 1 AND 32),
    CONSTRAINT audit_hash_len CHECK (blob_hash IS NULL OR octet_length(blob_hash) = 32)
);

CREATE INDEX audit_events_created_idx ON audit_events (created_at DESC, id DESC);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_key_id, created_at DESC);
CREATE INDEX audit_events_action_idx ON audit_events (action, created_at DESC);
