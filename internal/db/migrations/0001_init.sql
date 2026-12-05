-- 0001_init.sql: initial schema for API keys, blobs and files.
-- The migration runner wraps each file in a transaction.

CREATE TABLE api_keys (
    id          uuid PRIMARY KEY,
    name        text NOT NULL,
    key_hash    bytea NOT NULL,
    key_prefix  text NOT NULL,
    scopes      text[] NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz,
    CONSTRAINT api_keys_hash_len CHECK (octet_length(key_hash) = 32),
    CONSTRAINT api_keys_name_len CHECK (char_length(name) BETWEEN 1 AND 128),
    CONSTRAINT api_keys_prefix_len CHECK (char_length(key_prefix) BETWEEN 1 AND 32)
);

CREATE UNIQUE INDEX api_keys_key_hash_key ON api_keys (key_hash);

CREATE TABLE blobs (
    hash         bytea PRIMARY KEY,
    size_bytes   bigint NOT NULL,
    stored_bytes bigint NOT NULL,
    codec        smallint NOT NULL,
    ref_count    integer NOT NULL DEFAULT 0,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT blobs_hash_len CHECK (octet_length(hash) = 32),
    CONSTRAINT blobs_size_nonneg CHECK (size_bytes >= 0),
    CONSTRAINT blobs_stored_nonneg CHECK (stored_bytes >= 0),
    CONSTRAINT blobs_codec_valid CHECK (codec IN (0, 1)),
    CONSTRAINT blobs_refcount_nonneg CHECK (ref_count >= 0)
);

CREATE TABLE files (
    id           uuid PRIMARY KEY,
    owner_id     uuid NOT NULL REFERENCES api_keys (id) ON DELETE RESTRICT,
    blob_hash    bytea NOT NULL REFERENCES blobs (hash) ON DELETE RESTRICT,
    name         text NOT NULL,
    content_type text NOT NULL DEFAULT 'application/octet-stream',
    size_bytes   bigint NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT files_name_len CHECK (char_length(name) BETWEEN 1 AND 255),
    CONSTRAINT files_name_safe CHECK (name !~ '[/\\]'),
    CONSTRAINT files_size_nonneg CHECK (size_bytes >= 0),
    CONSTRAINT files_content_type_len CHECK (char_length(content_type) BETWEEN 1 AND 255)
);

CREATE INDEX files_owner_created_idx ON files (owner_id, created_at DESC, id DESC);
CREATE INDEX files_blob_hash_idx ON files (blob_hash);
CREATE INDEX blobs_unreferenced_idx ON blobs (created_at) WHERE ref_count = 0;

