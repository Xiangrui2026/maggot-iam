CREATE TABLE keycloak_account_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    enabled boolean NOT NULL,
    available_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    processed_at timestamptz
);

CREATE INDEX keycloak_account_events_ready
    ON keycloak_account_events (issuer, available_at, id) WHERE processed_at IS NULL;
CREATE INDEX keycloak_account_events_ordered
    ON keycloak_account_events (issuer, subject, id) WHERE processed_at IS NULL;
