#!/usr/bin/env bash
set -euo pipefail

: "${IAM_SITE:?Set the IAM hostname}"
[[ $IAM_SITE =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]

proxy=$(docker ps -q --filter label=com.docker.compose.project=shit-pool \
    --filter label=com.docker.compose.service=web)
[[ -n $proxy && $proxy != *$'\n'* ]]
network=maggot-iam-ingress
if [[ $(docker inspect --format '{{if index .NetworkSettings.Networks "maggot-iam-ingress"}}yes{{end}}' "$proxy") != yes ]]; then
    docker network connect --gw-priority -1 "$network" "$proxy"
fi

endpoint=http://127.0.0.1:2019
route_id=maggot-iam-public
route_version=maggot-iam-public-v2
if docker exec "$proxy" wget -qO- "$endpoint/id/$route_id" | jq -e --arg version "$route_version" \
    'any(.. | objects; .["@id"]? == $version)' >/dev/null; then
    exit 0
fi

config=$(docker exec "$proxy" wget -qO- "$endpoint/config/apps/http/servers")
server=$(jq -er '[to_entries[] | select(any(.value.listen[]?; endswith(":443"))) | .key]
    | if length == 1 then .[0] else error("Expected one TLS server") end' <<< "$config")
if jq -e --arg server "$server" --arg host "$IAM_SITE" \
    --arg id "$route_id" 'any(.[$server].routes[]? | select(.["@id"] != $id) | .match[]?.host[]?; . == $host)' <<< "$config" >/dev/null; then
    echo 'The IAM hostname already has a route owned by another configuration.' >&2
    exit 1
fi

route=$(cat <<CADDY | docker exec -i "$proxy" caddy adapt --config /dev/stdin --adapter caddyfile | jq -ce --arg id "$route_id" --arg version "$route_version" '.apps.http.servers[].routes[0] | .["@id"] = $id | .handle[0].routes[0]["@id"] = $version'
$IAM_SITE {
    @keycloak_admin path /identity/admin /identity/admin/*
    route {
        respond @keycloak_admin 404
        reverse_proxy /identity/* maggot-iam-keycloak:8080
        reverse_proxy maggot-iam-web:3000
    }
}
CADDY
)
method=POST
target="$endpoint/config/apps/http/servers/$server/routes"
if jq -e --arg server "$server" --arg id "$route_id" 'any(.[$server].routes[]?; .["@id"] == $id)' <<< "$config" >/dev/null; then
    method=PATCH
    target="$endpoint/id/$route_id"
fi
# Reach the loopback-only Caddy API without publishing its management port.
proxy_pid=$(docker inspect --format '{{.State.Pid}}' "$proxy")
printf '%s' "$route" | nsenter --target "$proxy_pid" --net curl -fsS --max-time 10 -X "$method" \
    -H 'Content-Type: application/json' --data-binary @- "$target"
