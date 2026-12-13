import json
import sys
from ipaddress import ip_address
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import ProxyHandler, Request, build_opener


def realm_admin(address, site, settings_file):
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
        line.split("=", 1) for line in Path(settings_file).read_text(encoding="utf-8").splitlines()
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
    return admin, settings


def enable_optional_otp(admin, realm):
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
            admin("PUT", flow_path(child), actual | {"requirement": desired["requirement"]})

    if branch["requirement"] != "CONDITIONAL":
        admin("PUT", flow_path(parent), branch | {"requirement": "CONDITIONAL"})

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


def configure_account_console(admin, realm):
    desired = next(client for client in realm["clients"] if client["clientId"] == "account-console")
    clients = admin("GET", "/clients?" + urlencode({"clientId": desired["clientId"]}))
    client, = (client for client in clients if client["clientId"] == desired["clientId"])
    path = f"/clients/{client['id']}"
    if client["fullScopeAllowed"]:
        raise RuntimeError("Account console must restrict its token to the mapped client roles")

    mapper_path = path + "/protocol-mappers/models"
    mappers = {row["name"]: row for row in admin("GET", mapper_path)}
    for expected in desired["protocolMappers"]:
        current = mappers.get(expected["name"])
        if current is None:
            admin("POST", mapper_path, expected)
        elif any(current.get(key) != value for key, value in expected.items()):
            admin("PUT", f"{mapper_path}/{current['id']}", current | expected)

    scopes = {row["name"]: row["id"] for row in admin("GET", "/client-scopes")}
    default_scopes = {row["name"] for row in admin("GET", path + "/default-client-scopes")}
    for name in set(desired["defaultClientScopes"]) - default_scopes:
        admin("PUT", f"{path}/default-client-scopes/{scopes[name]}")
    print("Keycloak account console access tokens include self-service account roles.")


def configure_account_directory(admin, secret):
    client_id = "maggot-iam-directory"

    def find_client(name):
        clients = admin("GET", "/clients?" + urlencode({"clientId": name}))
        return next((client for client in clients if client["clientId"] == name), None)

    desired = {
        "clientId": client_id, "protocol": "openid-connect", "enabled": True,
        "publicClient": False, "clientAuthenticatorType": "client-secret", "secret": secret,
        "standardFlowEnabled": False, "implicitFlowEnabled": False,
        "directAccessGrantsEnabled": False, "serviceAccountsEnabled": True, "fullScopeAllowed": False,
        "defaultClientScopes": [], "optionalClientScopes": [],
        "protocolMappers": [{
            "name": "Directory reader role", "protocol": "openid-connect",
            "protocolMapper": "oidc-usermodel-client-role-mapper",
            "config": {"usermodel.clientRoleMapping.clientId": "realm-management",
                       "claim.name": "resource_access.realm-management.roles", "multivalued": "true",
                       "jsonType.label": "String", "access.token.claim": "true"},
        }],
    }
    if find_client(client_id) is None:
        admin("POST", "/clients", desired)
    client = find_client(client_id)
    client_path = f"/clients/{client['id']}"
    if any(client.get(key) != desired[key] for key in (
        "publicClient", "serviceAccountsEnabled", "fullScopeAllowed", "standardFlowEnabled",
        "implicitFlowEnabled", "directAccessGrantsEnabled",
    )):
        raise RuntimeError("Directory client has unexpected permissions or grant types")

    scope_name = "kc-admin-api"

    def admin_api_scope():
        return next((scope for scope in admin("GET", "/client-scopes") if scope["name"] == scope_name), None)

    if admin_api_scope() is None:
        admin("POST", "/client-scopes", {
            "name": scope_name, "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
            "protocolMappers": [{
                "name": "admin-api-audience", "protocol": "openid-connect",
                "protocolMapper": "oidc-admin-api-audience-mapper",
                "config": {"access.token.claim": "true", "introspection.token.claim": "true"},
            }],
        })
    scope = admin_api_scope()
    if scope["id"] not in {row["id"] for row in admin("GET", client_path + "/default-client-scopes")}:
        admin("PUT", f"{client_path}/default-client-scopes/{scope['id']}")

    management = find_client("realm-management")
    role = admin("GET", f"/clients/{management['id']}/roles/view-users")
    account = admin("GET", client_path + "/service-account-user")
    for path in (
        f"{client_path}/scope-mappings/clients/{management['id']}",
        f"/users/{account['id']}/role-mappings/clients/{management['id']}",
    ):
        if role["id"] not in {row["id"] for row in admin("GET", path)}:
            admin("POST", path, [role])
    print("Keycloak read-only account directory client is configured.")


def configure_device_sessions(admin, realm):
    portal = next(client for client in realm["clients"] if client["clientId"] == "maggot-web")
    mapper = next(row for row in portal["protocolMappers"] if row["protocolMapper"] == "maggot-iam-device-session-expiry")
    clients = admin("GET", "/clients?" + urlencode({"clientId": portal["clientId"]}))
    client, = (row for row in clients if row["clientId"] == portal["clientId"])
    path = f"/clients/{client['id']}/protocol-mappers/models"
    current = next((row for row in admin("GET", path) if row["name"] == mapper["name"]), None)
    if current is None:
        admin("POST", path, mapper)
    elif any(current.get(key) != value for key, value in mapper.items()):
        admin("PUT", f"{path}/{current['id']}", current | mapper)

    fields = ("loginTheme", "rememberMe", "ssoSessionIdleTimeout", "ssoSessionMaxLifespan",
              "ssoSessionIdleTimeoutRememberMe", "ssoSessionMaxLifespanRememberMe")
    desired = {field: realm[field] for field in fields}
    current = admin("GET", "")
    if any(current.get(field) != value for field, value in desired.items()):
        admin("PUT", "", desired)
    print("Keycloak trusted device login and session lifetimes are configured.")


if __name__ == "__main__":
    operation, address, site, settings_file, realm_file = sys.argv[1:]
    admin, settings = realm_admin(address, site, settings_file)
    if operation == "account-directory":
        configure_account_directory(admin, settings["IAM_KEYCLOAK_DIRECTORY_SECRET"])
    else:
        configure = {"optional-otp": enable_optional_otp, "account-console": configure_account_console,
                     "device-sessions": configure_device_sessions}[operation]
        realm = json.loads(Path(realm_file).read_text(encoding="utf-8"))
        configure(admin, realm)
