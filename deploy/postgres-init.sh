#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    --set=iam_password="$IAM_DB_PASSWORD" --set=keycloak_password="$KC_DB_PASSWORD" <<'SQL'
CREATE ROLE maggot_iam LOGIN PASSWORD :'iam_password';
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_password';
CREATE DATABASE maggot_iam OWNER maggot_iam;
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE maggot_iam FROM PUBLIC;
REVOKE CONNECT ON DATABASE keycloak FROM PUBLIC;
SQL
