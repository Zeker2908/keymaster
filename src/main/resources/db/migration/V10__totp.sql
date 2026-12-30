ALTER TABLE refresh_token DROP CONSTRAINT refresh_token_reason_chk;
ALTER TABLE refresh_token ADD CONSTRAINT refresh_token_reason_chk CHECK (revoked_reason IS NULL OR revoked_reason IN
    ('LOGOUT', 'REUSE', 'PASSWORD_CHANGED', 'USER_DISABLED', 'SESSION_LIMIT', 'ADMIN', 'TOTP_CHANGED'));

CREATE TABLE totp_credential (
    principal_id       uuid        PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    secret_ciphertext  bytea       NOT NULL,
    secret_nonce       bytea       NOT NULL,
    master_key_version integer     NOT NULL,
    confirmed_at       timestamptz,
    last_used_step     bigint,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT totp_credential_ciphertext_chk
        CHECK (octet_length(secret_ciphertext) >= 16),

    CONSTRAINT totp_credential_nonce_chk
        CHECK (octet_length(secret_nonce) = 12),

    CONSTRAINT totp_credential_key_version_chk
        CHECK (master_key_version > 0)
);

CREATE TABLE totp_recovery_code (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    principal_id uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    code_hash    bytea       NOT NULL,
    used_at      timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT totp_recovery_code_hash_chk
        CHECK (octet_length(code_hash) = 32),

    CONSTRAINT totp_recovery_code_uq
        UNIQUE (principal_id, code_hash)
);
CREATE INDEX totp_recovery_code_principal_idx ON totp_recovery_code (principal_id);

CREATE TABLE login_challenge (
    token_hash      text        PRIMARY KEY,
    principal_id    uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    login           text        NOT NULL,
    created_at      timestamptz NOT NULL,
    expires_at      timestamptz NOT NULL,
    consumed_at     timestamptz,
    failed_attempts integer     NOT NULL DEFAULT 0,

    CONSTRAINT login_challenge_hash_chk
        CHECK (token_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT login_challenge_login_chk
        CHECK (login <> ''),

    CONSTRAINT login_challenge_expiry_chk
        CHECK (expires_at > created_at),

    CONSTRAINT login_challenge_attempts_chk
        CHECK (failed_attempts >= 0)
);
CREATE INDEX login_challenge_principal_idx ON login_challenge (principal_id);
CREATE INDEX login_challenge_expires_idx ON login_challenge (expires_at);

INSERT INTO public_rule (service, method, path, system) VALUES
    ('keymaster', 'POST', '/api/keymaster/v1/auth/login/totp',     true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/web/login/totp', true);

INSERT INTO role_rule (role_id, service, method, path, system)
SELECT r.id, 'keymaster', 'POST', p.path, true
FROM role r
CROSS JOIN (VALUES
    ('/api/keymaster/v1/auth/totp/setup'),
    ('/api/keymaster/v1/auth/totp/confirm'),
    ('/api/keymaster/v1/auth/totp/disable'),
    ('/api/keymaster/v1/auth/totp/recovery-codes/regenerate')
) AS p(path)
WHERE r.name = 'account';

UPDATE rules_state
SET version = version + 1,
    updated_at = now()
WHERE id = 1;
