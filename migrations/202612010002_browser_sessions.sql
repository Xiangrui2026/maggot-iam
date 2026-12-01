ALTER TABLE principals ADD COLUMN display_name text;

CREATE TABLE browser_flows (
    state_hash bytea PRIMARY KEY,
    nonce text NOT NULL,
    code_verifier text NOT NULL,
    destination text NOT NULL CHECK (destination IN ('account', 'admin', 'register')),
    expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);

CREATE INDEX browser_flows_expiry ON browser_flows (expires_at);

CREATE TABLE browser_sessions (
    id_hash bytea PRIMARY KEY,
    issuer text NOT NULL,
    subject text NOT NULL,
    display_name text,
    acr text,
    idp_session text,
    csrf text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '30 minutes'
);

CREATE INDEX browser_sessions_expiry ON browser_sessions (expires_at);
CREATE INDEX browser_sessions_subject ON browser_sessions (issuer, subject);
CREATE INDEX browser_sessions_idp_session ON browser_sessions (issuer, idp_session);

CREATE TABLE browser_logout_events (
    issuer text NOT NULL,
    jti text NOT NULL,
    subject text,
    sid text,
    issued_at bigint NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT now() + interval '10 minutes',
    PRIMARY KEY (issuer, jti)
);

CREATE INDEX browser_logout_events_expiry ON browser_logout_events (expires_at);
