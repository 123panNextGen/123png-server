-- 0004_users_sessions.sql: multi-user accounts, login sessions and user-owned
-- files/shares.
--
-- Existing API keys are preserved by creating a "legacy" machine user whose id
-- equals the old api_key id. Existing files/shares therefore keep their owner
-- ids and remain accessible through the same keys.

CREATE TABLE users (
    id            uuid PRIMARY KEY,
    username      text NOT NULL,
    email         text,
    password_hash text,
    is_admin      boolean NOT NULL DEFAULT false,
    status        text NOT NULL DEFAULT 'active',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz,
    CONSTRAINT users_username_len CHECK (char_length(username) BETWEEN 3 AND 64),
    CONSTRAINT users_email_len CHECK (email IS NULL OR char_length(email) BETWEEN 3 AND 254),
    CONSTRAINT users_status_valid CHECK (status IN ('active', 'disabled'))
);

CREATE UNIQUE INDEX users_username_lower_key ON users (lower(username));
CREATE UNIQUE INDEX users_email_lower_key ON users (lower(email)) WHERE email IS NOT NULL;

INSERT INTO users (id, username, email, password_hash, is_admin, created_at)
SELECT id, 'legacy-' || replace(id::text, '-', ''), NULL, NULL, false, created_at
FROM api_keys;

ALTER TABLE api_keys ADD COLUMN user_id uuid;
UPDATE api_keys SET user_id = id;
ALTER TABLE api_keys ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE api_keys
    ADD CONSTRAINT api_keys_user_fk FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE;
CREATE INDEX api_keys_user_idx ON api_keys (user_id, created_at DESC);

ALTER TABLE files DROP CONSTRAINT files_owner_id_fkey;
ALTER TABLE files
    ADD CONSTRAINT files_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE RESTRICT;

ALTER TABLE shares DROP CONSTRAINT shares_owner_id_fkey;
ALTER TABLE shares
    ADD CONSTRAINT shares_owner_id_fkey FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE RESTRICT;

CREATE TABLE sessions (
    id           uuid PRIMARY KEY,
    user_id      uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    token_prefix text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz,
    revoked_at   timestamptz,
    user_agent   text,
    remote_addr  text,
    CONSTRAINT sessions_hash_len CHECK (octet_length(token_hash) = 32),
    CONSTRAINT sessions_prefix_len CHECK (char_length(token_prefix) BETWEEN 1 AND 32)
);

CREATE INDEX sessions_user_idx ON sessions (user_id, created_at DESC);
CREATE INDEX sessions_expiry_idx ON sessions (expires_at) WHERE revoked_at IS NULL;

ALTER TABLE audit_events ADD COLUMN actor_user_id uuid;
CREATE INDEX audit_events_user_idx ON audit_events (actor_user_id, created_at DESC);
