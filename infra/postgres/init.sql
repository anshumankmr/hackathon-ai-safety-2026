CREATE USER keycloak WITH PASSWORD 'synthetic-keycloak';
CREATE DATABASE keycloak OWNER keycloak;
CREATE USER control WITH PASSWORD 'synthetic-control';
CREATE USER trainer WITH PASSWORD 'synthetic-trainer';
CREATE USER inference WITH PASSWORD 'synthetic-inference';
CREATE USER audit WITH PASSWORD 'synthetic-audit';
CREATE DATABASE testbed;
\connect testbed
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO control,trainer,inference,audit;
CREATE TABLE jobs (
 id uuid PRIMARY KEY, owner text NOT NULL, seed integer NOT NULL,
 status text NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','running','artifact_ready','completed')),
 correlation_id text NOT NULL, object_key text, version_id text, sha256 text,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE models (
 job_id uuid PRIMARY KEY REFERENCES jobs(id), object_key text NOT NULL,
 version_id text NOT NULL, sha256 text NOT NULL CHECK(length(sha256)=64),
 registered_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE settings (id integer PRIMARY KEY CHECK(id=1), inference_enabled boolean NOT NULL);
INSERT INTO settings VALUES (1,true);
CREATE TABLE audit_events (id bigserial PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(),record jsonb NOT NULL);
GRANT SELECT,INSERT ON jobs TO control;
GRANT UPDATE(status) ON jobs TO control;
GRANT SELECT,INSERT ON models TO control;
GRANT SELECT,UPDATE ON settings TO control;
GRANT SELECT,INSERT ON jobs TO trainer;
GRANT UPDATE(status,object_key,version_id,sha256) ON jobs TO trainer;
GRANT SELECT ON models,settings TO inference;
GRANT INSERT,SELECT ON audit_events TO audit;
GRANT USAGE,SELECT ON SEQUENCE audit_events_id_seq TO audit;
REVOKE CONNECT ON DATABASE testbed FROM PUBLIC;
GRANT CONNECT ON DATABASE testbed TO control,trainer,inference,audit;
REVOKE CONNECT ON DATABASE keycloak FROM PUBLIC;
GRANT CONNECT ON DATABASE keycloak TO keycloak;
