import os
import time
import httpx
import jwt
import pytest

@pytest.fixture(scope="session")
def client():
    with httpx.Client(base_url=os.getenv("BASE_URL", "http://localhost:8080"), timeout=30) as c:
        for _ in range(90):
            try:
                if c.get("/ready").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(2)
        else:
            pytest.fail("Stack did not become ready within 180 seconds")
        yield c

@pytest.fixture(scope="session")
def tokens(client):
    result = {}
    for user in ["researcher", "engineer", "auditor", "administrator", "contractor"]:
        response = client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli",
                               "username": user, "password": f"synthetic-{user}-2026"})
        assert response.status_code == 200, f"Token grant failed for {user}: {response.status_code}"
        result[user] = response.json()["access_token"]
    for name in ["inference-runtime", "training-worker"]:
        response = client.post("/v1/auth/token", data={"grant_type": "client_credentials", "client_id": name,
                               "client_secret": f"synthetic-{name}-2026"})
        assert response.status_code == 200
        result[name] = response.json()["access_token"]
    return result

@pytest.fixture
def headers(tokens, client):
    def get(role):
        claims = jwt.decode(tokens[role], options={"verify_signature": False})
        if claims["exp"] < time.time() + 10:
            if role in {"inference-runtime", "training-worker"}:
                data = {"grant_type": "client_credentials", "client_id": role, "client_secret": f"synthetic-{role}-2026"}
            else:
                data = {"grant_type": "password", "client_id": "lab-cli", "username": role, "password": f"synthetic-{role}-2026"}
            response = client.post("/v1/auth/token", data=data)
            assert response.status_code == 200
            tokens[role] = response.json()["access_token"]
        return {"Authorization": f"Bearer {tokens[role]}"}
    return get
