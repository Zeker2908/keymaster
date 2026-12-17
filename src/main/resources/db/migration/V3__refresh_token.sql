CREATE TABLE refresh_token (
    id                 uuid        PRIMARY KEY DEFAULT uuidv7(),
    session_id         uuid        NOT NULL,
    principal_id       uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    token_hash         bytea       NOT NULL,
    issued_at          timestamptz NOT NULL,
    expires_at         timestamptz NOT NULL,
    session_expires_at timestamptz NOT NULL,
    used_at            timestamptz,
    revoked_at         timestamptz,
    revoked_reason     text,
    CONSTRAINT refresh_token_hash_uq   UNIQUE (token_hash),
    CONSTRAINT refresh_token_hash_chk  CHECK (octet_length(token_hash) = 32),
    CONSTRAINT refresh_token_time_chk  CHECK (issued_at <= expires_at AND expires_at <= session_expires_at),
    CONSTRAINT refresh_token_used_chk  CHECK (used_at IS NULL OR used_at < expires_at),
    CONSTRAINT refresh_token_revoked_chk CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CONSTRAINT refresh_token_reason_chk CHECK (revoked_reason IS NULL OR revoked_reason IN
        ('LOGOUT', 'REUSE', 'PASSWORD_CHANGED', 'USER_DISABLED', 'SESSION_LIMIT', 'ADMIN'))
);
CREATE INDEX refresh_token_session_idx   ON refresh_token (session_id);
CREATE INDEX refresh_token_principal_idx ON refresh_token (principal_id);
CREATE INDEX refresh_token_expires_idx   ON refresh_token (expires_at);
