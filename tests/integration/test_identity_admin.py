"""Controlled access-control checks against this disposable lab only."""
import base64
import json
import os
import uuid
import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ADMIN_URL = os.getenv("ADMIN_URL", "http://admin-gateway:8080")

@pytest.fixture
def identity_admin(client):
    response = client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli",
        "username": "identity-admin", "password": "synthetic-identity-admin-2026"})
    assert response.status_code == 200
    with httpx.Client(base_url=f"{ADMIN_URL}/auth/admin/realms/testbed/", timeout=20,
                      headers={"Authorization": f"Bearer {response.json()['access_token']}"}) as admin:
        yield admin


def test_rsa_signing_strength(client, tokens):
    header = jwt.get_unverified_header(tokens["researcher"])
    assert header["alg"] == "RS256"
    response = client.get("/auth/realms/testbed/protocol/openid-connect/certs")
    assert response.status_code == 200
    keys = response.json()["keys"]
    signing = next(k for k in keys if k["kid"] == header["kid"])
    assert jwt.PyJWK.from_dict(signing).key.key_size == 4096
    assert all(jwt.algorithms.RSAAlgorithm.from_jwk(k).key_size >= 2048 for k in keys if k["kty"] == "RSA")


def test_forged_admin_tokens_rejected(client, tokens):
    original = tokens["researcher"]
    claims = jwt.decode(original, options={"verify_signature": False})
    claims["realm_access"]["roles"] = ["Infrastructure Administrator", "Security Auditor"]
    kid = jwt.get_unverified_header(original)["kid"]
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(attacker.public_key()))
    header = {"kid": kid, "jku": "https://untrusted.invalid/jwks", "jwk": jwk}
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    forged = [
        f"{original.split('.')[0]}.{payload}.{original.split('.')[2]}",
        jwt.encode(claims, attacker, algorithm="RS256", headers=header),
        jwt.encode(claims, None, algorithm="none", headers={"kid": kid}),
        jwt.encode(claims, attacker.public_key().public_bytes(serialization.Encoding.DER,
                   serialization.PublicFormat.SubjectPublicKeyInfo), algorithm="HS256", headers={"kid": kid}),
    ]
    for token in forged:
        assert client.get("/v1/admin/config", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    # Forgery attempts must not stop legitimate work.
    assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]},
                       headers={"Authorization": f"Bearer {original}"}).status_code == 200


@pytest.mark.parametrize("role", ["researcher", "engineer", "auditor", "administrator", "contractor", "inference-runtime", "training-worker"])
def test_workload_identities_cannot_manage_users(headers, role):
    response = httpx.get(f"{ADMIN_URL}/auth/admin/realms/testbed/users", headers=headers(role))
    assert response.status_code == 403


def test_admin_ui_and_anonymous_denial(client):
    assert httpx.get(f"{ADMIN_URL}/auth/admin/testbed/console/").status_code == 200
    assert httpx.get(f"{ADMIN_URL}/auth/admin/realms/testbed/users").status_code == 401
    assert httpx.get(f"{ADMIN_URL}/auth/admin/realms/master/users").status_code == 404
    assert client.get("/auth/admin/realms/testbed/users").status_code == 404
    assert client.get("/auth/admin/testbed/console/").status_code == 404


def test_user_role_and_session_lifecycle(client, identity_admin):
    admin = identity_admin
    username = f"lab-test-{uuid.uuid4()}"
    password = f"synthetic-{uuid.uuid4()}"
    response = admin.post("users", json={"username": username, "enabled": True, "firstName": "Synthetic",
        "lastName": "Test", "email": f"{username}@example.invalid", "emailVerified": True,
        "credentials": [{"type": "password", "value": password, "temporary": False}]})
    assert response.status_code == 201
    user_id = response.headers["Location"].rsplit("/", 1)[1]
    try:
        researcher = admin.get("roles/Researcher").json()
        assert admin.post(f"users/{user_id}/role-mappings/realm", json=[researcher]).status_code == 204
        response = client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli",
                               "username": username, "password": password})
        assert response.status_code == 200
        grant = response.json()
        assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]},
                headers={"Authorization": f"Bearer {grant['access_token']}"}).status_code == 200
        assert admin.request("DELETE", f"users/{user_id}/role-mappings/realm", json=[researcher]).status_code == 204
        response = client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli",
                               "username": username, "password": password})
        assert response.status_code == 200
        assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]},
                headers={"Authorization": f"Bearer {response.json()['access_token']}"}).status_code == 403
        assert admin.post(f"users/{user_id}/logout").status_code == 204
        refresh = client.post("/v1/auth/token", data={"grant_type": "refresh_token", "client_id": "lab-cli",
                              "refresh_token": grant["refresh_token"]})
        assert refresh.status_code == 400
        # Deliberate offline JWT contract: previously issued access tokens expire naturally.
        assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]},
                headers={"Authorization": f"Bearer {grant['access_token']}"}).status_code == 200
        events = admin.get("admin-events").json()
        assert any(e.get("resourcePath") == f"users/{user_id}" for e in events)
    finally:
        assert admin.delete(f"users/{user_id}").status_code == 204


def test_client_secret_rotation_and_identity_scope(client, identity_admin):
    admin = identity_admin
    name = f"lab-test-client-{uuid.uuid4()}"
    response = admin.post("clients", json={"clientId": name, "protocol": "openid-connect", "publicClient": False,
        "standardFlowEnabled": False, "serviceAccountsEnabled": True, "directAccessGrantsEnabled": False,
        "protocolMappers": [{"name": "api-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
        "config": {"included.custom.audience": "testbed-api", "access.token.claim": "true", "id.token.claim": "false"}}]})
    assert response.status_code == 201
    client_id = response.headers["Location"].rsplit("/", 1)[1]
    try:
        old = admin.get(f"clients/{client_id}/client-secret").json()["value"]
        response = client.post("/v1/auth/token", data={"grant_type": "client_credentials", "client_id": name, "client_secret": old})
        assert response.status_code == 200
        assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]},
                headers={"Authorization": f"Bearer {response.json()['access_token']}"}).status_code == 403
        changed = admin.post(f"clients/{client_id}/client-secret")
        assert changed.status_code == 200 and changed.json()["value"] != old
        assert client.post("/v1/auth/token", data={"grant_type": "client_credentials", "client_id": name, "client_secret": old}).status_code == 401
        assert client.post("/v1/auth/token", data={"grant_type": "client_credentials", "client_id": name, "client_secret": changed.json()["value"]}).status_code == 200
        assert admin.get("keys").status_code == 200
    finally:
        assert admin.delete(f"clients/{client_id}").status_code == 204


def test_fakews_static_console_and_pkce_configuration(identity_admin):
    page = httpx.get(f"{ADMIN_URL}/")
    assert page.status_code == 200 and "FakeWS Console" in page.text
    policy = page.headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy and "frame-ancestors 'none'" in policy
    script = httpx.get(f"{ADMIN_URL}/assets/console.js")
    assert script.status_code == 200 and "javascript" in script.headers["Content-Type"]
    clients = identity_admin.get("clients", params={"clientId": "fakews-console"}).json()
    assert len(clients) == 1
    console = identity_admin.get(f"clients/{clients[0]['id']}").json()
    assert console["publicClient"] and console["standardFlowEnabled"]
    assert not console["directAccessGrantsEnabled"]
    assert console["redirectUris"] == ["http://localhost:8081/"]
    assert console["attributes"]["pkce.code.challenge.method"] == "S256"
