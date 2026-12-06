-- 0003_shares.sql: signed, expiring public share links.

CREATE TABLE shares (
    id             uuid PRIMARY KEY,
    file_id        uuid NOT NULL REFERENCES files (id) ON DELETE CASCADE,
    owner_id       uuid NOT NULL REFERENCES api_keys (id) ON DELETE RESTRICT,
    token_hash     bytea NOT NULL UNIQUE,
    token_prefix   text NOT NULL,
    expires_at     timestamptz,
    max_downloads  bigint NOT NULL DEFAULT 0,
    download_count bigint NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at     timestamptz,
    CONSTRAINT shares_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT shares_prefix_len CHECK (char_length(token_prefix) BETWEEN 1 AND 32),
    CONSTRAINT shares_max_downloads_nonneg CHECK (max_downloads >= 0),
    CONSTRAINT shares_download_count_nonneg CHECK (download_count >= 0)
);

CREATE INDEX shares_file_idx ON shares (file_id);
CREATE INDEX shares_owner_idx ON shares (owner_id, created_at DESC);
CREATE INDEX shares_expiry_idx ON shares (expires_at) WHERE revoked_at IS NULL;
