ALTER TABLE signing_key
    ADD COLUMN master_key_version integer NOT NULL
        CONSTRAINT signing_key_master_key_version_chk CHECK (master_key_version > 0),
    ALTER COLUMN private_key_enc DROP NOT NULL,
    ALTER COLUMN nonce DROP NOT NULL;
