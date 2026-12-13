ALTER TABLE native_users ADD COLUMN first_name text, ADD COLUMN last_name text, ADD COLUMN attributes jsonb NOT NULL DEFAULT '{}';
CREATE INDEX native_sessions_sub ON native_sessions(sub);
CREATE INDEX native_sessions_deadline ON native_sessions(deadline);
CREATE INDEX native_flows_deadline ON native_flows(deadline);
CREATE INDEX native_grants_deadline ON native_grants(deadline);
