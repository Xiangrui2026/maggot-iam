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
if docker exec "$proxy" wget -qO /dev/null "$endpoint/id/$route_id"; then
    exit 0
fi

config=$(docker exec "$proxy" wget -qO- "$endpoint/config/apps/http/servers")
server=$(jq -er '[to_entries[] | select(any(.value.listen[]?; endswith(":443"))) | .key]
    | if length == 1 then .[0] else error("Expected one TLS server") end' <<< "$config")
if jq -e --arg server "$server" --arg host "$IAM_SITE" \
    'any(.[$server].routes[]?.match[]?.host[]?; . == $host)' <<< "$config" >/dev/null; then
    echo 'The IAM hostname already has a route owned by another configuration.' >&2
    exit 1
fi

route=$(cat <<CADDY | docker exec -i "$proxy" caddy adapt --config /dev/stdin --adapter caddyfile | jq -ce --arg id "$route_id" '.apps.http.servers[].routes[0] | .["@id"] = $id'
$IAM_SITE {
    @keycloak_admin path /identity/admin /identity/admin/*
    respond @keycloak_admin 404
    handle /identity/* {
        reverse_proxy maggot-iam-keycloak:8080
    }
    handle {
        reverse_proxy maggot-iam-web:3000
    }
}
CADDY
)
printf '%s' "$route" | docker exec -i "$proxy" sh -c \
    'file=$(mktemp); trap '\''rm -f "$file"'\'' EXIT; cat > "$file"; wget -qO- --header="Content-Type: application/json" --post-file="$file" "$1"' \
    sh "$endpoint/config/apps/http/servers/$server/routes"
