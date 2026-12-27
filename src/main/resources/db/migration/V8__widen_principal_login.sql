ALTER TABLE principal
    DROP CONSTRAINT principal_login_chk;

ALTER TABLE principal
    ADD CONSTRAINT principal_login_chk CHECK (login ~ '^[a-z0-9._-]{3,64}$');
