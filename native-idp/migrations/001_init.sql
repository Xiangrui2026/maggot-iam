CREATE TABLE native_users (
 sub text PRIMARY KEY, username text NOT NULL, email text, verified boolean NOT NULL DEFAULT false,
 enabled boolean NOT NULL DEFAULT true, password_hash text NOT NULL, otp bytea,
 require_otp boolean NOT NULL DEFAULT false, last_step bigint NOT NULL DEFAULT -1, created bigint NOT NULL DEFAULT (extract(epoch FROM clock_timestamp())*1000)::bigint
);
CREATE UNIQUE INDEX native_name ON native_users(lower(username));
CREATE UNIQUE INDEX native_email ON native_users(lower(email));
CREATE TABLE native_sessions (
 hash text PRIMARY KEY, sid uuid UNIQUE NOT NULL, sub text REFERENCES native_users NOT NULL,
 acr text NOT NULL, started bigint NOT NULL, deadline bigint NOT NULL
);
CREATE TABLE native_grants (
 hash text PRIMARY KEY, kind text NOT NULL, client text NOT NULL,
 sid uuid NOT NULL REFERENCES native_sessions(sid) ON DELETE CASCADE,
 data jsonb NOT NULL, deadline bigint NOT NULL
);
CREATE INDEX native_grants_sid ON native_grants(sid);
CREATE TABLE native_flows(hash text PRIMARY KEY, binding text NOT NULL, data jsonb NOT NULL, deadline bigint NOT NULL);
CREATE TABLE native_limits(name text PRIMARY KEY, total int NOT NULL, deadline bigint NOT NULL);

-- Only sessions that reached a successful token exchange have relying parties.
CREATE TABLE native_parties(sid uuid NOT NULL REFERENCES native_sessions(sid) ON DELETE CASCADE,
 client text NOT NULL, PRIMARY KEY(sid,client));
CREATE TABLE native_logout(id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 sid uuid NOT NULL, sub text NOT NULL, client text NOT NULL, due bigint NOT NULL, attempts int NOT NULL DEFAULT 0);
CREATE FUNCTION native_logout_queue() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO native_logout(sid,sub,client,due)
 SELECT OLD.sid,OLD.sub,client,floor(extract(epoch FROM now()))::bigint FROM native_parties WHERE sid=OLD.sid;
 IF FOUND THEN PERFORM pg_notify('native_logout', ''); END IF;
 RETURN OLD;
END;
$$;
CREATE TRIGGER native_logout_event BEFORE DELETE ON native_sessions FOR EACH ROW EXECUTE FUNCTION native_logout_queue();
