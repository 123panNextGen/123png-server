-- 0007_p2p.sql: peer advertisements and cached chunk manifests.
--
-- Peers are authenticated devices owned by a user. An advertisement is only a
-- hint: every chunk is verified by the downloading client against a manifest
-- obtained from the server. Manifests are content-addressed and deliberately
-- independent of file metadata so deduplicated blobs share one manifest.

CREATE TABLE p2p_peers (
    id           uuid PRIMARY KEY,
    owner_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         text NOT NULL,
    endpoint     text NOT NULL,
    public_key   bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    CONSTRAINT p2p_peers_name_len CHECK (char_length(name) BETWEEN 1 AND 128),
    CONSTRAINT p2p_peers_endpoint_len CHECK (char_length(endpoint) BETWEEN 1 AND 512),
    CONSTRAINT p2p_peers_public_key_len CHECK (octet_length(public_key) = 32)
);

CREATE INDEX p2p_peers_owner_idx ON p2p_peers (owner_id, last_seen_at DESC);
CREATE INDEX p2p_peers_expiry_idx ON p2p_peers (expires_at);

CREATE TABLE p2p_peer_blobs (
    peer_id      uuid NOT NULL REFERENCES p2p_peers (id) ON DELETE CASCADE,
    blob_hash    bytea NOT NULL REFERENCES blobs (hash) ON DELETE CASCADE,
    size_bytes   bigint NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (peer_id, blob_hash),
    CONSTRAINT p2p_peer_blobs_hash_len CHECK (octet_length(blob_hash) = 32),
    CONSTRAINT p2p_peer_blobs_size_nonneg CHECK (size_bytes >= 0)
);

CREATE INDEX p2p_peer_blobs_hash_idx ON p2p_peer_blobs (blob_hash, last_seen_at DESC);

CREATE TABLE p2p_manifests (
    blob_hash    bytea PRIMARY KEY REFERENCES blobs (hash) ON DELETE CASCADE,
    chunk_size   bigint NOT NULL,
    chunk_count  integer NOT NULL,
    hashes       bytea NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT p2p_manifests_hash_len CHECK (octet_length(blob_hash) = 32),
    CONSTRAINT p2p_manifests_chunk_size_positive CHECK (chunk_size > 0),
    CONSTRAINT p2p_manifests_chunk_count_positive CHECK (chunk_count > 0),
    CONSTRAINT p2p_manifests_hashes_len CHECK (octet_length(hashes) = chunk_count * 32)
);
