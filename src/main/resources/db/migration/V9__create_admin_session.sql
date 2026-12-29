CREATE TABLE admin_session (
    session_id_hash             text        PRIMARY KEY,
    principal_id                uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    login                       text        NOT NULL,
    secret_ciphertext           bytea       NOT NULL,
    secret_nonce                bytea       NOT NULL,
    master_key_version          integer     NOT NULL,
    created_at                  timestamptz NOT NULL,
    last_seen_at                timestamptz NOT NULL,
    access_expires_at           timestamptz NOT NULL,
    refresh_expires_at          timestamptz NOT NULL,
    refresh_absolute_expires_at timestamptz NOT NULL,
    expires_at                  timestamptz NOT NULL,
    flash_type                  text,
    flash_message               text,

    CONSTRAINT admin_session_hash_chk
        CHECK (session_id_hash ~ '^[0-9a-f]{64}$'),

    CONSTRAINT admin_session_login_chk
        CHECK (login <> ''),

    CONSTRAINT admin_session_ciphertext_chk
        CHECK (octet_length(secret_ciphertext) >= 16),

    CONSTRAINT admin_session_nonce_chk
        CHECK (octet_length(secret_nonce) = 12),

    CONSTRAINT admin_session_key_version_chk
        CHECK (master_key_version > 0),

    CONSTRAINT admin_session_expiry_chk
        CHECK (refresh_expires_at <= expires_at
               AND expires_at <= refresh_absolute_expires_at),

    CONSTRAINT admin_session_flash_chk
        CHECK ((flash_type IS NULL) = (flash_message IS NULL)
               AND (flash_type IS NULL OR flash_type IN ('success', 'error')))
);

CREATE INDEX admin_session_principal_idx ON admin_session (principal_id);
CREATE INDEX admin_session_refresh_expires_idx ON admin_session (refresh_expires_at);
CREATE INDEX admin_session_expires_idx ON admin_session (expires_at);
