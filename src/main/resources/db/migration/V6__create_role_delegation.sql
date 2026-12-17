CREATE TABLE role_delegation (
    manager_role_id    uuid        NOT NULL REFERENCES role (id) ON DELETE RESTRICT,
    assignable_role_id uuid        NOT NULL REFERENCES role (id) ON DELETE RESTRICT,
    created_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (manager_role_id, assignable_role_id),
    CONSTRAINT role_delegation_self_chk CHECK (manager_role_id <> assignable_role_id)
);
CREATE INDEX role_delegation_assignable_idx ON role_delegation (assignable_role_id);

INSERT INTO public_rule (method, path, system)
VALUES ('POST', '/api/keymaster/v1/auth/token', true);
