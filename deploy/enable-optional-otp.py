import json
import sys
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener


def migrate(address, site, settings_file, realm_file):
    address = ip_address(address)
    host = f"[{address}]" if address.version == 6 else str(address)
    base = f"http://{host}:8080/identity"
    opener = build_opener(ProxyHandler({}))
    headers = {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Port": "443",
        "X-Forwarded-Host": site,
    }

    def request(method, path, body=None, content_type="application/json"):
        try:
            with opener.open(
                Request(base + path, body, headers | {"Content-Type": content_type}, method=method),
                timeout=15,
            ) as response:
                data = response.read()
        except HTTPError as error:
            raise RuntimeError(f"Keycloak {method} {path}: HTTP {error.code}") from None
        return json.loads(data) if data else None

    def admin(method, path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        return request(method, "/admin/realms/maggot-iam" + path, body)

    settings = dict(
        line.split("=", 1) for line in Path(settings_file).read_text().splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    token = request(
        "POST", "/realms/master/protocol/openid-connect/token",
        urlencode({
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": settings.get("KC_BOOTSTRAP_ADMIN_USERNAME", "maggot-bootstrap"),
            "password": settings["KC_BOOTSTRAP_ADMIN_PASSWORD"],
        }).encode(),
        "application/x-www-form-urlencoded",
    )
    headers["Authorization"] = "Bearer " + token["access_token"]

    realm = json.loads(Path(realm_file).read_text())
    flows = {flow["alias"]: flow for flow in realm["authenticationFlows"]}
    parent = "Maggot credentials"
    child = "Maggot enrolled OTP"

    def flow_path(alias):
        return f"/authentication/flows/{quote(alias, safe='')}/executions"

    def executions(alias):
        return [row for row in admin("GET", flow_path(alias)) if row["level"] == 0]

    siblings = executions(parent)
    expected = flows[parent]["authenticationExecutions"]
    if [row["displayName"] for row in siblings[:2]] != [row["flowAlias"] for row in expected[:2]]:
        raise RuntimeError("Unexpected Keycloak login flow before the optional OTP branch")
    if any(row["requirement"] != "CONDITIONAL" for row in siblings[:2]):
        raise RuntimeError("Expected existing password and administrator OTP branches")
    branch = next((row for row in siblings if row["displayName"] == child), None)
    if branch is None:
        admin("POST", flow_path(parent) + "/flow", {"alias": child, "type": "basic-flow"})
        branch = next(row for row in executions(parent) if row["displayName"] == child)
    if branch["index"] != 2:
        raise RuntimeError("Optional OTP branch must follow the administrator OTP branch")

    children = executions(child)
    expected_children = flows[child]["authenticationExecutions"]
    if [row["providerId"] for row in children] != [row["authenticator"] for row in expected_children[:len(children)]]:
        raise RuntimeError("Unexpected executions in the optional OTP branch")
    for row in expected_children[len(children):]:
        admin("POST", flow_path(child) + "/execution", {"provider": row["authenticator"], "priority": row["priority"]})

    configs = {row["alias"]: row for row in realm["authenticatorConfig"]}
    for actual, desired in zip(executions(child), expected_children, strict=True):
        if config_alias := desired.get("authenticatorConfig"):
            config = configs[config_alias]
            execution = admin("GET", f"/authentication/executions/{actual['id']}")
            if config_id := execution.get("authenticatorConfig"):
                path = f"/authentication/config/{config_id}"
                stored = admin("GET", path)
                if any(stored.get(key) != value for key, value in config.items()):
                    admin("PUT", path, stored | config)
            else:
                admin("POST", f"/authentication/executions/{actual['id']}/config", config)
        if actual["requirement"] != desired["requirement"]:
            admin("PUT", flow_path(child), {"id": actual["id"], "requirement": desired["requirement"]})

    if branch["requirement"] != "CONDITIONAL":
        admin("PUT", flow_path(parent), {"id": branch["id"], "requirement": "CONDITIONAL"})

    profile = admin("GET", "/users/profile")
    changed = False
    for attribute in profile["attributes"]:
        if attribute["name"] in {"firstName", "lastName", "email"} and "required" in attribute:
            del attribute["required"]
            changed = True
    if changed:
        admin("PUT", "/users/profile", profile)

    actions = {row["alias"]: row for row in admin("GET", "/authentication/required-actions")}
    for desired in realm["requiredActions"]:
        alias = desired["alias"]
        path = f"/authentication/required-actions/{quote(alias, safe='')}"
        current = actions.get(alias)
        if current is None:
            admin("POST", "/authentication/register-required-action", {"name": desired["name"], "providerId": desired["providerId"]})
            current = admin("GET", path)
        if not current["enabled"] or current["defaultAction"]:
            admin("PUT", path, current | {"enabled": True, "defaultAction": False})

    print("Keycloak self-service actions and optional OTP are configured.")


if __name__ == "__main__":
    migrate(*sys.argv[1:])
