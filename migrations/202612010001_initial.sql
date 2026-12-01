CREATE TABLE principals (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('user', 'service')),
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE identity_links (
    issuer text NOT NULL,
    subject text NOT NULL,
    principal_id uuid NOT NULL REFERENCES principals (id),
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE platform_admins (
    issuer text NOT NULL,
    subject text NOT NULL,
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE organizations (
    id text PRIMARY KEY,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE applications (
    id text PRIMARY KEY,
    name text NOT NULL,
    manifest_version integer NOT NULL DEFAULT 0 CHECK (manifest_version >= 0)
);

CREATE TABLE application_maintainers (
    app_id text NOT NULL REFERENCES applications (id),
    principal_id uuid NOT NULL REFERENCES principals (id),
    PRIMARY KEY (app_id, principal_id)
);

CREATE TABLE organization_apps (
    org_id text NOT NULL REFERENCES organizations (id),
    app_id text NOT NULL REFERENCES applications (id),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (org_id, app_id)
);

CREATE TABLE memberships (
    org_id text NOT NULL REFERENCES organizations (id),
    principal_id uuid NOT NULL REFERENCES principals (id),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (org_id, principal_id)
);

CREATE TABLE scope_types (
    app_id text NOT NULL REFERENCES applications (id),
    kind text NOT NULL,
    PRIMARY KEY (app_id, kind)
);

CREATE TABLE application_scopes (
    org_id text NOT NULL,
    app_id text NOT NULL,
    kind text NOT NULL,
    ref text NOT NULL,
    archived_at timestamptz,
    PRIMARY KEY (org_id, app_id, kind, ref),
    FOREIGN KEY (org_id, app_id) REFERENCES organization_apps (org_id, app_id),
    FOREIGN KEY (app_id, kind) REFERENCES scope_types (app_id, kind),
    CHECK ((kind = 'organization') = (ref = '')),
    CHECK (kind <> 'organization' OR archived_at IS NULL)
);

CREATE TABLE permissions (
    app_id text NOT NULL REFERENCES applications (id),
    key text NOT NULL,
    PRIMARY KEY (app_id, key)
);

CREATE TABLE permission_targets (
    app_id text NOT NULL,
    permission_key text NOT NULL,
    scope_kind text NOT NULL,
    PRIMARY KEY (app_id, permission_key, scope_kind),
    FOREIGN KEY (app_id, permission_key) REFERENCES permissions (app_id, key),
    FOREIGN KEY (app_id, scope_kind) REFERENCES scope_types (app_id, kind)
);

CREATE TABLE role_templates (
    app_id text NOT NULL REFERENCES applications (id),
    key text NOT NULL,
    manifest_version integer NOT NULL,
    permissions jsonb NOT NULL,
    PRIMARY KEY (app_id, key, manifest_version)
);

CREATE TABLE role_versions (
    org_id text NOT NULL,
    app_id text NOT NULL,
    key text NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    name text NOT NULL,
    PRIMARY KEY (org_id, app_id, key, version),
    FOREIGN KEY (org_id, app_id) REFERENCES organization_apps (org_id, app_id)
);

CREATE TABLE role_permissions (
    org_id text NOT NULL,
    app_id text NOT NULL,
    role_key text NOT NULL,
    role_version integer NOT NULL,
    permission_key text NOT NULL,
    PRIMARY KEY (org_id, app_id, role_key, role_version, permission_key),
    FOREIGN KEY (org_id, app_id, role_key, role_version)
        REFERENCES role_versions (org_id, app_id, key, version),
    FOREIGN KEY (app_id, permission_key) REFERENCES permissions (app_id, key)
);

CREATE TABLE role_bindings (
    id uuid PRIMARY KEY,
    org_id text NOT NULL,
    app_id text NOT NULL,
    principal_id uuid NOT NULL,
    role_key text NOT NULL,
    role_version integer NOT NULL,
    scope_kind text NOT NULL,
    scope_ref text NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    FOREIGN KEY (org_id, principal_id) REFERENCES memberships (org_id, principal_id),
    FOREIGN KEY (org_id, app_id, role_key, role_version)
        REFERENCES role_versions (org_id, app_id, key, version),
    FOREIGN KEY (org_id, app_id, scope_kind, scope_ref)
        REFERENCES application_scopes (org_id, app_id, kind, ref)
);

CREATE INDEX role_bindings_live_lookup
    ON role_bindings (org_id, app_id, principal_id) WHERE revoked_at IS NULL;
CREATE INDEX role_bindings_live_member
    ON role_bindings (org_id, principal_id) WHERE revoked_at IS NULL;

CREATE TABLE admin_delegations (
    org_id text NOT NULL,
    app_id text NOT NULL,
    principal_id uuid NOT NULL,
    role_key text NOT NULL,
    role_version integer NOT NULL,
    scope_kind text NOT NULL,
    scope_ref text NOT NULL,
    PRIMARY KEY (org_id, app_id, principal_id, role_key, role_version, scope_kind, scope_ref),
    FOREIGN KEY (org_id, principal_id) REFERENCES memberships (org_id, principal_id),
    FOREIGN KEY (org_id, app_id, role_key, role_version)
        REFERENCES role_versions (org_id, app_id, key, version),
    FOREIGN KEY (org_id, app_id, scope_kind, scope_ref)
        REFERENCES application_scopes (org_id, app_id, kind, ref)
);

CREATE TABLE query_clients (
    issuer text NOT NULL,
    client_id text NOT NULL,
    subject text NOT NULL,
    app_id text NOT NULL REFERENCES applications (id),
    enabled boolean NOT NULL DEFAULT true,
    PRIMARY KEY (issuer, client_id),
    UNIQUE (issuer, client_id, app_id),
    UNIQUE (issuer, subject)
);

CREATE TABLE query_organizations (
    issuer text NOT NULL,
    client_id text NOT NULL,
    app_id text NOT NULL,
    org_id text NOT NULL,
    PRIMARY KEY (issuer, client_id, org_id),
    FOREIGN KEY (issuer, client_id, app_id) REFERENCES query_clients (issuer, client_id, app_id),
    FOREIGN KEY (org_id, app_id) REFERENCES organization_apps (org_id, app_id)
);

CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_issuer text NOT NULL,
    actor_subject text NOT NULL,
    action text NOT NULL,
    details jsonb NOT NULL
);
