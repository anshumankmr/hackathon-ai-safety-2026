"""Runs inside a workload container during owner-authorized identity migration.

Recovery credentials arrive on stdin, never command-line arguments or files.
The temporary master recovery client is removed even if provisioning fails.
"""
import json
import sys
import httpx

settings = json.load(sys.stdin)
base = "http://keycloak:8080/auth"
with httpx.Client(timeout=30) as client:
    grant = client.post(f"{base}/realms/master/protocol/openid-connect/token", data={
        "grant_type": "client_credentials", "client_id": settings["recovery_client"],
        "client_secret": settings["recovery_secret"],
    })
    if grant.status_code != 200:
        raise SystemExit(f"Recovery authentication failed ({grant.status_code}); no token logged")
    client.headers["Authorization"] = f"Bearer {grant.json()['access_token']}"
    def call(method, path, **kwargs):
        response = client.request(method, f"{base}/admin/{path}", **kwargs)
        if response.is_error:
            raise RuntimeError(f"Identity provisioning operation failed: {method} {path} ({response.status_code})")
        return response

    recovery = call("GET", "realms/master/clients", params={"clientId": settings["recovery_client"]}).json()
    if len(recovery) != 1:
        raise SystemExit("Unable to uniquely identify temporary recovery client")
    try:
        user = settings["user"]
        existing = call("GET", "realms/testbed/users", params={"username": user["username"], "exact": "true"}).json()
        if not existing:
            # Role mappings are assigned through their own endpoint after creation.
            call("POST", "realms/testbed/users", json={k: v for k, v in user.items() if k != "clientRoles"})
            existing = call("GET", "realms/testbed/users", params={"username": user["username"], "exact": "true"}).json()
        if len(existing) != 1:
            raise RuntimeError("Identity admin account was not uniquely resolved")
        management = call("GET", "realms/testbed/clients", params={"clientId": "realm-management"}).json()[0]["id"]
        role = call("GET", f"realms/testbed/clients/{management}/roles/realm-admin").json()
        call("POST", f"realms/testbed/users/{existing[0]['id']}/role-mappings/clients/{management}", json=[role])
        console = settings["console_client"]
        installed = call("GET", "realms/testbed/clients", params={"clientId": console["clientId"]}).json()
        if installed:
            call("PUT", f"realms/testbed/clients/{installed[0]['id']}", json={**installed[0], **console})
        else:
            call("POST", "realms/testbed/clients", json=console)
        components = call("GET", "realms/testbed/components", params={"type": "org.keycloak.keys.KeyProvider"}).json()
        expected = {**settings["provider"], "providerType": "org.keycloak.keys.KeyProvider"}
        found = [p for p in components if p["name"] == expected["name"]]
        if found:
            call("PUT", f"realms/testbed/components/{found[0]['id']}", json={**found[0], **expected})
        else:
            realm_id = call("GET", "realms/testbed").json()["id"]
            call("POST", "realms/testbed/components", json={**expected, "parentId": realm_id})
        call("PUT", "realms/testbed", json={"defaultSignatureAlgorithm": "RS256"})
        call("PUT", "realms/testbed/events/config", json={"eventsEnabled": True, "eventsExpiration": 604800,
              "eventsListeners": ["jboss-logging"], "adminEventsEnabled": True, "adminEventsDetailsEnabled": False})
        print("Provisioned testbed identity admin, RSA-4096 signing and identity audit events; existing data preserved.")
    finally:
        call("DELETE", f"realms/master/clients/{recovery[0]['id']}")
        print("Removed temporary master recovery client.")
