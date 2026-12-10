-- 0008_share_password.sql: optional bcrypt-protected public share links.
--
-- The plaintext password is never stored; it is supplied via the
-- X-Share-Password request header on public content/P2P requests.

ALTER TABLE shares ADD COLUMN password_hash text;

ALTER TABLE shares
    ADD CONSTRAINT shares_password_hash_len
    CHECK (password_hash IS NULL OR char_length(password_hash) BETWEEN 20 AND 100);
