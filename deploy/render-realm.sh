#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 || ! $2 =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]]; then
    echo 'Usage: render-realm.sh <realm-file> <public-hostname>' >&2
    exit 2
fi

jq --arg site "https://$2" --arg secret '${IAM_WEB_CLIENT_SECRET}' '
    .sslRequired = "all"
    | .clients |= map(
        if .clientId == "maggot-web" then
            .publicClient = false
            | .clientAuthenticatorType = "client-secret"
            | .secret = $secret
            | .redirectUris = [($site + "/oidc/callback")]
            | .attributes["post.logout.redirect.uris"] = ($site + "/")
            | .attributes["backchannel.logout.url"] = "http://maggot-iam-web:3000/oidc/backchannel-logout"
        elif .clientId == "maggot-admin" then
            .enabled = false
            | .redirectUris = []
        else . end)
' "$1"
