#!/usr/bin/env bash
set -euo pipefail
umask 077
revision=$1
source_dir=$2
site=$3
root=/opt/maggot-iam
base=$root/native
previous=$(cat "$root/.native-active")
[[ $previous =~ ^[0-9a-f]{40}$ && $revision =~ ^[0-9a-f]{40}$ && $site =~ ^[a-z0-9.-]+$ ]]
gitdb=(git --git-dir="$root/deploy.git")
"${gitdb[@]}" merge-base --is-ancestor "$previous" "$revision"
if "${gitdb[@]}" diff --quiet "$previous" "$revision" -- native-idp/{Cargo.lock,Cargo.toml,Dockerfile,src,migrations,compose.yaml}; then
    exit 0
fi
# Schema changes require a separate backup, restore test and rollback decision.
if ! "${gitdb[@]}" diff --quiet "$previous" "$revision" -- native-idp/migrations; then
    echo 'Native schema has changed. Rehearse and apply the migration before promotion.' >&2
    exit 1
fi
image="ghcr.io/xiangrui2026/maggot-iam:native-$revision"
docker pull --quiet "$image"
[[ $(docker image inspect -f '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") == "$revision" ]]
candidate="$root/releases/$revision/native"
install -d -m 0700 "$candidate"
install -m 0600 "$source_dir/native-idp/compose.yaml" "$candidate/compose.yaml"
printf 'IAM_SITE=%s\nNATIVE_SHA=%s\nNATIVE_CONFIG=%s\nNATIVE_ALIAS=maggot-iam-keycloak\n' "$site" "$revision" "$base/config" > "$candidate/release.env"
run_compose() {
    local path=$1
    shift
    docker compose --project-name maggot-native --env-file "$path/release.env" -f "$path/compose.yaml" "$@"
}
run_compose "$candidate" config --quiet
bring_up() {
    run_compose "$1" up --pull never --detach --wait --wait-timeout 90 identity
}
if ! bring_up "$candidate" || ! curl -fsS --retry 3 --max-time 8 "https://$site/identity/realms/maggot-iam/.well-known/openid-configuration" | jq -e --arg issuer "https://$site/identity/realms/maggot-iam" '.issuer==$issuer' >/dev/null; then
    bring_up "$base"
    exit 1
fi
install -m 0600 "$candidate/release.env" "$candidate/compose.yaml" "$base"
printf '%s\n' "$revision" > "$root/.native-new"
mv -fT "$root/.native-new" "$root/.native-active"
