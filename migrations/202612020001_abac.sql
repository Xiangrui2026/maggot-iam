ALTER TABLE query_clients ADD COLUMN uses_abac boolean NOT NULL DEFAULT false;

INSERT INTO scope_types (app_id, kind) SELECT id, 'application' FROM applications
ON CONFLICT DO NOTHING;

CREATE TABLE attribute_definitions (
    app_id text NOT NULL REFERENCES applications (id),
    source text NOT NULL CHECK (source IN ('subject', 'resource')),
    key text NOT NULL,
    value_type text NOT NULL CHECK (value_type IN ('string', 'boolean', 'number', 'string_set')),
    PRIMARY KEY (app_id, source, key)
);

CREATE TABLE subject_attributes (
    app_id text NOT NULL,
    source text GENERATED ALWAYS AS ('subject'::text) STORED,
    key text NOT NULL,
    principal_id uuid NOT NULL REFERENCES principals (id),
    value jsonb NOT NULL CHECK (value <> 'null'::jsonb),
    PRIMARY KEY (app_id, principal_id, key),
    FOREIGN KEY (app_id, source, key) REFERENCES attribute_definitions (app_id, source, key)
);

CREATE TABLE access_policies (
    app_id text NOT NULL,
    key text NOT NULL,
    permission text NOT NULL,
    enabled boolean NOT NULL,
    conditions jsonb NOT NULL CHECK (jsonb_typeof(conditions) = 'array' AND jsonb_array_length(conditions) BETWEEN 1 AND 16),
    PRIMARY KEY (app_id, key),
    FOREIGN KEY (app_id, permission) REFERENCES permissions (app_id, key)
);

CREATE INDEX access_policies_enabled ON access_policies (app_id, permission) WHERE enabled;

CREATE TABLE abac_scopes (
    app_id text NOT NULL,
    kind text NOT NULL CHECK (kind NOT IN ('organization', 'application')),
    ref text NOT NULL CHECK (ref <> ''),
    archived boolean NOT NULL,
    PRIMARY KEY (app_id, kind, ref),
    FOREIGN KEY (app_id, kind) REFERENCES scope_types (app_id, kind)
);

CREATE FUNCTION iam_abac_client(text, text, text) RETURNS text LANGUAGE SQL STABLE AS $$
    SELECT client.app_id FROM query_clients client
    WHERE client.issuer = $1 AND client.client_id = $2 AND client.subject = $3
      AND client.enabled AND client.uses_abac
      AND NOT EXISTS (
          SELECT 1 FROM identity_links link JOIN principals principal ON principal.id = link.principal_id
          WHERE link.issuer = client.issuer AND link.subject = client.subject
            AND (NOT principal.enabled OR principal.kind <> 'service')
      );
$$;

CREATE FUNCTION iam_attribute_matches(actual jsonb, expected jsonb, kind text, comparison text)
RETURNS boolean LANGUAGE SQL IMMUTABLE AS $$
    SELECT CASE
        WHEN actual IS NULL THEN false
        WHEN kind = 'string_set' THEN CASE
            WHEN jsonb_typeof(actual) <> 'array' THEN false
            WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(actual) item WHERE jsonb_typeof(item) <> 'string') THEN false
            WHEN comparison = 'exists' THEN true
            WHEN comparison = 'contains' THEN actual @> jsonb_build_array(expected)
            ELSE false
        END
        WHEN jsonb_typeof(actual) <> kind THEN false
        WHEN comparison = 'exists' THEN true
        WHEN comparison = 'eq' THEN actual = expected
        WHEN kind = 'number' AND comparison = 'gte' THEN actual >= expected
        WHEN kind = 'number' AND comparison = 'lte' THEN actual <= expected
        ELSE false
    END;
$$;
