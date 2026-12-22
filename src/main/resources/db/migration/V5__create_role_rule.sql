CREATE TABLE role_rule (
    id         uuid        PRIMARY KEY DEFAULT uuidv7(),
    role_id    uuid        NOT NULL REFERENCES role (id) ON DELETE RESTRICT,
    service    text        NOT NULL,
    method     text        NOT NULL,
    path       text        NOT NULL,
    system     boolean     NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT role_rule_service_chk
        CHECK (service ~ '^[a-z][a-z0-9-]{0,62}$'),

    CONSTRAINT role_rule_method_chk
        CHECK (method IN ('*','GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')),

    CONSTRAINT role_rule_path_chk
        CHECK (path ~ '^/' AND path !~ '//' AND path !~ '^/.+/$'
               AND char_length(path) <= 256 AND path !~ '[[:cntrl:][:space:]]'),

    CONSTRAINT role_rule_uq UNIQUE (service, role_id, method, path)
);

CREATE TABLE public_rule (
    id           uuid        PRIMARY KEY DEFAULT uuidv7(),
    service      text        NOT NULL,
    method       text        NOT NULL,
    path         text        NOT NULL,
    system       boolean     NOT NULL DEFAULT false,
    created_at   timestamptz NOT NULL DEFAULT now(),

    CONSTRAINT public_rule_service_chk
        CHECK (service ~ '^[a-z][a-z0-9-]{0,62}$'),

    CONSTRAINT public_rule_method_chk
        CHECK (method IN ('*','GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS')),

    CONSTRAINT public_rule_path_chk
        CHECK (path ~ '^/' AND path !~ '//' AND path !~ '^/.+/$'
               AND char_length(path) <= 256 AND path !~ '[[:cntrl:][:space:]]'),

    CONSTRAINT public_rule_uq UNIQUE (service, method, path)
);

CREATE TABLE rules_state (
    id         smallint    PRIMARY KEY CHECK (id = 1),
    version    bigint      NOT NULL,
    updated_at timestamptz NOT NULL
);

INSERT INTO rules_state VALUES (1, 1, now());

INSERT INTO public_rule (service, method, path, system) VALUES
    ('keymaster', 'POST', '/api/keymaster/v1/auth/login',          true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/refresh',        true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/logout',         true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/logout/all',     true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/web/login',      true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/web/refresh',    true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/web/logout',     true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/web/logout/all', true),
    ('keymaster', 'POST', '/api/keymaster/v1/auth/token',          true),
    ('keymaster', 'GET', '/api/keymaster/v1/jwks',                 true),
    ('keymaster', 'GET', '/api/keymaster/v1/rules',                true);

INSERT INTO role_rule (role_id, service, method, path, system)
SELECT id, 'keymaster', '*', '/api/keymaster/v1/admin/**', true
FROM role WHERE name = 'admin';

INSERT INTO role_rule (role_id, service, method, path, system)
SELECT id, 'keymaster', 'POST', '/api/keymaster/v1/auth/password', true
FROM role WHERE name = 'account';

CREATE OR REPLACE FUNCTION prevent_rules_state_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Deleting rules_state is not allowed';
END;
$$;

CREATE TRIGGER rules_state_no_delete
    BEFORE DELETE ON rules_state
    FOR EACH ROW
    EXECUTE FUNCTION prevent_rules_state_delete();