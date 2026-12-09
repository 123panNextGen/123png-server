-- 0006_api_key_expiry.sql: optional API key lifetime.
--
-- Existing keys keep working (NULL = never expires). Expiry is enforced on
-- every authentication attempt; the auth cache stores the timestamp so a
-- cached key cannot outlive its deadline.

ALTER TABLE api_keys ADD COLUMN expires_at timestamptz;

CREATE INDEX api_keys_expiry_idx ON api_keys (expires_at)
    WHERE expires_at IS NOT NULL AND revoked_at IS NULL;
