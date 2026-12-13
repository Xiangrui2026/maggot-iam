#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -ne 2 || ! $1 =~ ^[0-9a-f]{40}$ || ! $2 =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
    echo 'Usage: install-release.sh <commit-SHA> <public-hostname>' >&2
    exit 2
fi
revision=$1
site=$2
source_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
deployment=/opt/maggot-iam
release="$deployment/releases/$revision"
env_file="$deployment/.env.production"
image=ghcr.io/xiangrui2026/maggot-iam
export COMPOSE_PARALLEL_LIMIT=1

install -d -m 0750 "$deployment" "$release"
exec 9>"$deployment/.deploy.lock"
flock -w 180 9

if ! docker network inspect maggot-iam-ingress >/dev/null 2>&1; then
    docker network create maggot-iam-ingress >/dev/null
fi
subnet=$(docker network inspect maggot-iam-ingress --format '{{(index .IPAM.Config 0).Subnet}}')
if [[ ! -f $env_file ]]; then
    {
        printf 'IAM_SITE=%s\nIAM_INGRESS_SUBNET=%s\n' "$site" "$subnet"
        for setting in POSTGRES_PASSWORD IAM_DB_PASSWORD KC_DB_PASSWORD IAM_WEB_CLIENT_SECRET KC_BOOTSTRAP_ADMIN_PASSWORD; do
            printf '%s=%s\n' "$setting" "$(openssl rand -hex 32)"
        done
    } > "$env_file"
fi
grep -Fxq "IAM_SITE=$site" "$env_file"
grep -Fxq "IAM_INGRESS_SUBNET=$subnet" "$env_file"
if ! grep -q '^IAM_KEYCLOAK_DIRECTORY_SECRET=' "$env_file"; then
    printf '\nIAM_KEYCLOAK_DIRECTORY_SECRET=%s\n' "$(openssl rand -hex 32)" >> "$env_file"
fi

if [[ -f "$deployment/.native-active" ]]; then
    docker image inspect "$image:$revision" >/dev/null 2>&1 || docker pull --quiet "$image:$revision"
elif ! docker image inspect "$image:$revision" "$image-keycloak:$revision" >/dev/null 2>&1; then
    if ! { docker pull --quiet "$image:$revision" && docker pull --quiet "$image-keycloak:$revision"; }; then
        download=$(mktemp -d "$deployment/.images.XXXXXX")
        trap 'rm -f -- "$download/images.tar.gz" "$download/images.tar.gz.sha256"; rmdir -- "$download"' EXIT
        assets="https://github.com/Xiangrui2026/maggot-iam/releases/download/release-$revision"
        for artifact in images.tar.gz images.tar.gz.sha256; do
            curl --fail --silent --show-error --location --retry 3 --max-time 600 "$assets/$artifact" -o "$download/$artifact"
        done
        (cd "$download" && sha256sum --check --status images.tar.gz.sha256)
        docker load --input "$download/images.tar.gz"
    fi
fi

read -r image_revision compose_sha <<< "$(docker image inspect "$image:$revision" --format \
    '{{index .Config.Labels "org.opencontainers.image.revision"}} {{index .Config.Labels "io.maggotiam.compose-sha256"}}')"
[[ $image_revision == "$revision" && $compose_sha =~ ^[0-9a-f]{64}$ ]]
if [[ ! -f "$deployment/.native-active" ]]; then
    [[ $(docker image inspect "$image-keycloak:$revision" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}') == "$revision" ]]
fi
printf '%s  %s\n' "$compose_sha" "$source_dir/compose.prod.yaml" | sha256sum --check --status

install -m 0644 "$source_dir/compose.prod.yaml" "$release/compose.prod.yaml"
install -m 0755 "$source_dir/deploy/postgres-init.sh" "$release/postgres-init.sh"
bash "$source_dir/deploy/render-realm.sh" "$source_dir/keycloak/maggot-iam-realm.json" "$site" > "$release/realm.json"
chmod 0644 "$release/realm.json"

export IMAGE_TAG="$revision" IAM_POSTGRES_INIT="$release/postgres-init.sh" IAM_REALM_FILE="$release/realm.json"
compose=(docker compose --project-name maggot-iam --env-file "$env_file" -f "$release/compose.prod.yaml")
"${compose[@]}" config --quiet
if [[ -f "$deployment/.native-active" ]]; then
    # Authentication is owned by the dedicated native Compose project. Avoid
    # restarting Postgres or bringing back Keycloak on a portal deployment.
    [[ $(docker inspect -f '{{.State.Health.Status}}' maggot-native-identity-1) == healthy ]]
    bash "$source_dir/deploy/update-native.sh" "$revision" "$source_dir" "$site"
    previous=$(cat "$deployment/current")
    if ! git --git-dir="$deployment/deploy.git" diff --quiet "$previous" "$revision" -- src web migrations sql Cargo.toml Cargo.lock Dockerfile compose.prod.yaml; then
        "${compose[@]}" up --no-deps --pull never --detach --wait --wait-timeout 90 iam
    fi
else
    docker pull --quiet postgres:17
    "${compose[@]}" up --pull never --detach --wait --wait-timeout 220
fi
"${compose[@]}" exec -T iam curl -fsS http://127.0.0.1:3000/health/live
"${compose[@]}" exec -T iam curl -fsS -H 'X-Forwarded-Proto: https' -H 'X-Forwarded-Port: 443' -H "X-Forwarded-Host: $site" \
    'http://maggot-iam-keycloak:8080/identity/realms/maggot-iam/.well-known/openid-configuration' \
    | jq -e --arg issuer "https://$site/identity/realms/maggot-iam" '.issuer == $issuer'

for operation in optional-otp account-console account-directory device-sessions; do
    [[ ! -f "$deployment/.native-active" ]] || break
    marker="$deployment/.realm-$operation-v1"
    if [[ -f $marker ]]; then
        continue
    fi
    keycloak=$("${compose[@]}" ps --quiet keycloak)
    address=$(docker inspect --format '{{(index .NetworkSettings.Networks "maggot-iam-ingress").IPAddress}}' "$keycloak")
    python3 "$source_dir/deploy/configure-keycloak.py" "$operation" "$address" "$site" "$env_file" "$release/realm.json"
    touch "$marker"
done

printf 'IAM_SITE=%s\n' "$site" > "$deployment/ingress.env"
install -m 0750 "$source_dir/deploy/reconcile-ingress.sh" "$deployment/reconcile-ingress.sh"
install -m 0750 "$source_dir/deploy/deploy-promoted-release.sh" "$deployment/deploy-promoted-release.sh"
install -m 0644 "$source_dir/deploy/maggot-iam-ingress."{service,timer} /etc/systemd/system/
install -m 0644 "$source_dir/deploy/maggot-iam-deploy."{service,timer} /etc/systemd/system/
systemctl daemon-reload
if [[ ${IAM_VERIFY_PUBLIC:-0} == 1 ]]; then
    systemctl start maggot-iam-ingress.service
    curl --fail --silent --show-error --retry 5 --retry-all-errors --retry-delay 4 --max-time 8 "https://$site/health/ready"
fi
printf '%s\n' "$revision" > "$deployment/.current.new"
mv -fT -- "$deployment/.current.new" "$deployment/current"
