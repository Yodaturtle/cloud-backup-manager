"""Creates the Keycloak test realm for the single sign-on tests.

Usage: keycloak_realm.py <keycloak-url> <application-url>
The admin account of the master realm is read from KC_ADMIN / KC_ADMIN_PASSWORD
(default admin/admin). The realm "cbm-test" is recreated on every call.

Realm content:
- client "cbm" (confidential, service account with view-users/view-clients),
  redirect addresses of the current and of earlier versions,
  client roles "backup-admin" and "backup-operator", back-channel logout to
  the application, full scope off, groups claim with full paths
- groups /Company/IT, /Company/IT/Support, /Company/Sales
  (role backup-operator)
- users alice (IT, role backup-admin), bob (Sales), carol (no access),
  dave (/Company/IT/Support), all with password "Test-Pass-1"
"""
import json
import os
import sys
import urllib.parse
import urllib.request

KC, APP = sys.argv[1].rstrip("/"), sys.argv[2].rstrip("/")
REALM = "cbm-test"
PASSWORD = "Test-Pass-1"


def admin_token():
    data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                   "username": os.environ.get("KC_ADMIN", "admin"),
                                   "password": os.environ.get("KC_ADMIN_PASSWORD", "admin")}).encode()
    with urllib.request.urlopen(KC + "/realms/master/protocol/openid-connect/token", data) as r:
        return json.load(r)["access_token"]


TOKEN = admin_token()


def call(method, path, body=None, ok=(200, 201, 204)):
    req = urllib.request.Request(KC + "/admin/realms" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            loc = r.headers.get("Location", "")
            return (json.loads(raw) if raw else None), loc
    except urllib.error.HTTPError as e:
        if e.code in ok:
            return None, ""
        raise SystemExit(f"{method} {path}: HTTP {e.code} {e.read()[:300]!r}")


def main():
    call("DELETE", "/" + REALM, ok=(204, 404))
    call("POST", "", {"realm": REALM, "enabled": True, "sslRequired": "none", "loginWithEmailAllowed": False})
    call("POST", f"/{REALM}/clients", {
        "clientId": "cbm", "protocol": "openid-connect", "publicClient": False,
        "secret": "cbm-secret", "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True, "fullScopeAllowed": False,
        "redirectUris": [APP + "/auth/oidc/callback", APP + "/api/v1/auth/oidc/callback"], "webOrigins": [APP],
        "attributes": {"post.logout.redirect.uris": APP + "/logged-out##" + APP + "/login?logged_out=1",
                       "backchannel.logout.url": APP + "/auth/oidc/backchannel-logout",
                       "backchannel.logout.session.required": "true", "pkce.code.challenge.method": "S256"},
        "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                             "config": {"full.path": "true", "claim.name": "groups", "id.token.claim": "true",
                                        "access.token.claim": "true", "userinfo.token.claim": "true"}}],
    })
    clients, _ = call("GET", f"/{REALM}/clients?clientId=cbm")
    cid = clients[0]["id"]
    for role in ("backup-admin", "backup-operator"):
        call("POST", f"/{REALM}/clients/{cid}/roles", {"name": role})
    roles = {r["name"]: r for r in call("GET", f"/{REALM}/clients/{cid}/roles")[0]}
    # Service account may read users/groups and clients (rule editor).
    sa, _ = call("GET", f"/{REALM}/clients/{cid}/service-account-user")
    rm = call("GET", f"/{REALM}/clients?clientId=realm-management")[0][0]["id"]
    rm_roles = {r["name"]: r for r in call("GET", f"/{REALM}/clients/{rm}/roles")[0]}
    call("POST", f"/{REALM}/users/{sa['id']}/role-mappings/clients/{rm}", [rm_roles["view-users"], rm_roles["view-clients"], rm_roles["view-realm"]])
    # Keycloak 26.8.2 and newer accept admin API tokens only with the
    # built-in client scope kc-admin-api (audience of the admin API).
    scopes = {x["name"]: x["id"] for x in call("GET", f"/{REALM}/client-scopes")[0]}
    if "kc-admin-api" in scopes:
        call("PUT", f"/{REALM}/clients/{cid}/optional-client-scopes/{scopes['kc-admin-api']}")
    # With "full scope allowed" off the roles must also be in the client's
    # scope, otherwise they are missing from the service account's token.
    call("POST", f"/{REALM}/clients/{cid}/scope-mappings/clients/{rm}", [rm_roles["view-users"], rm_roles["view-clients"], rm_roles["view-realm"]])

    _, loc = call("POST", f"/{REALM}/groups", {"name": "Company"})
    org = loc.rsplit("/", 1)[1]
    groups = {}
    for name in ("IT", "Sales"):
        _, loc = call("POST", f"/{REALM}/groups/{org}/children", {"name": name})
        groups[name] = loc.rsplit("/", 1)[1] if loc else None
    if not groups["IT"]:
        children = call("GET", f"/{REALM}/groups/{org}/children")[0]
        groups = {g["name"]: g["id"] for g in children}
    _, loc = call("POST", f"/{REALM}/groups/{groups['IT']}/children", {"name": "Support"})
    support = loc.rsplit("/", 1)[1] if loc else [g["id"] for g in call("GET", f"/{REALM}/groups/{groups['IT']}/children")[0]][0]
    call("POST", f"/{REALM}/groups/{groups['Sales']}/role-mappings/clients/{cid}", [roles["backup-operator"]])

    users = {}
    for name, first, last in (("alice", "Alice", "Admin"), ("bob", "Bob", "Operator"), ("carol", "Carol", "Nobody"), ("dave", "Dave", "Support")):
        _, loc = call("POST", f"/{REALM}/users", {"username": name, "enabled": True, "firstName": first, "lastName": last,
                                                 "email": f"{name}@example.org", "emailVerified": True,
                                                 "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}]})
        users[name] = loc.rsplit("/", 1)[1]
    call("PUT", f"/{REALM}/users/{users['alice']}/groups/{groups['IT']}")
    call("PUT", f"/{REALM}/users/{users['dave']}/groups/{support}")
    call("PUT", f"/{REALM}/users/{users['bob']}/groups/{groups['Sales']}")
    call("POST", f"/{REALM}/users/{users['alice']}/role-mappings/clients/{cid}", [roles["backup-admin"]])
    print(json.dumps({"realm": REALM, "issuer": f"{KC}/realms/{REALM}", "client_id": "cbm", "client_secret": "cbm-secret",
                      "users": users, "groups": {**groups, "Support": support, "Company": org}, "client": cid,
                      "roles": {k: v["id"] for k, v in roles.items()}}))


main()
