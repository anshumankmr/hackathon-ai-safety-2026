import datetime as dt
import json
from pathlib import Path
import uuid
import jwt
import numpy as np
import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from testbed import auth
from testbed.common import new_correlation
from testbed.model import digest, generate, predict, verify

ROOT = Path(__file__).resolve().parents[2]

@pytest.fixture(scope="module")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

@pytest.mark.parametrize("change", [{"exp": 1}, {"iss": "https://attacker.invalid"}, {"aud": "other"}, {"sub": None}])
def test_invalid_claims(signing_key, change):
    claims = {"sub": "test", "iss": auth.ISSUER, "aud": auth.AUDIENCE,
              "iat": dt.datetime.now(dt.timezone.utc), "exp": dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=1)}
    claims.update(change)
    token = jwt.encode(claims, signing_key, algorithm="RS256")
    with pytest.raises(jwt.PyJWTError):
        auth.decode(token, signing_key.public_key())

def test_wrong_signature_and_algorithm(signing_key):
    claims = {"sub": "test", "iss": auth.ISSUER, "aud": auth.AUDIENCE, "iat": 1, "exp": 9999999999}
    wrong = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for token in [jwt.encode(claims, wrong, algorithm="RS256"), jwt.encode(claims, "fake", algorithm="HS256")]:
        with pytest.raises(jwt.PyJWTError):
            auth.decode(token, signing_key.public_key())

def test_valid_jwt(signing_key):
    claims = {"sub": "test", "iss": auth.ISSUER, "aud": auth.AUDIENCE, "iat": 1, "exp": 9999999999}
    assert auth.decode(jwt.encode(claims, signing_key, algorithm="RS256"), signing_key.public_key())["sub"] == "test"

@pytest.mark.parametrize("permission,roles", list(auth.PERMISSIONS.items()))
def test_rbac_complete_matrix(permission, roles):
    all_roles = {r["name"] for r in json.loads((ROOT / "infra/keycloak/realm.json").read_text())["roles"]["realm"]}
    for role in all_roles:
        assert auth.allowed({"realm_access": {"roles": [role]}}, permission) == (role in roles)
    assert not auth.allowed({}, permission)

def test_model_deterministic_small_and_integrity():
    data = generate()
    assert data == generate()
    assert len(data) < 1_000_000
    verify(data, digest(data))
    assert 0 <= predict(data, [1, 2, 3, 4]) <= 1
    assert predict(data, [1, 1, 1, 1]) > predict(data, [-1, -1, -1, -1])
    with pytest.raises(ValueError):
        verify(data + b"tamper", digest(data))

def test_correlation_ids_cannot_inject_logs():
    assert str(uuid.UUID(new_correlation("secret\nnewline")))

def test_deployment_boundaries():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
    services = compose["services"]
    published = {name: svc["ports"] for name, svc in services.items() if "ports" in svc}
    assert published == {"gateway": ["127.0.0.1:8080:8080"], "admin-gateway": ["127.0.0.1:8081:8080"]}
    for name in ["application", "data", "monitoring"]:
        assert compose["networks"][name]["internal"]
    for service in services.values():
        assert "ALL" in service["cap_drop"]
        assert "no-new-privileges:true" in service["security_opt"]
        assert "mem_limit" in service
        for mount in service.get("volumes", []):
            assert not mount.startswith(("/", ".", "~"))
        assert not service.get("privileged", False)
    for workload in ["api", "inference", "trainer", "audit"]:
        env = services[workload]["environment"]
        assert "MINIO_ROOT_PASSWORD" not in env and "POSTGRES_PASSWORD" not in env
    assert "S3_ACCESS_KEY" not in services["audit"]["environment"]

def test_minio_read_only_inference_and_write_only_trainer():
    policies = ROOT / "infra/minio/policies"
    inference = json.loads((policies / "inference.json").read_text())
    assert set(inference["Statement"][0]["Action"]) == {"s3:GetObject", "s3:GetObjectVersion"}
    trainer = json.loads((policies / "trainer.json").read_text())
    assert trainer["Statement"][0]["Action"] == ["s3:PutObject"]

def test_feature_validation():
    from testbed.app import Features
    from pydantic import ValidationError
    for values in [[1], [1, 2, 3, float("nan")], [1, 2, 3, float("inf")]]:
        with pytest.raises(ValidationError):
            Features(features=values)


def test_weak_rsa_key_rejected():
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    claims = {"sub": "test", "iss": auth.ISSUER, "aud": auth.AUDIENCE, "iat": 1, "exp": 9999999999}
    with pytest.raises(jwt.InvalidKeyError):
        auth.decode(jwt.encode(claims, weak, algorithm="RS256"), weak.public_key())


def test_identity_admin_is_separate_from_workload_roles():
    realm = json.loads((ROOT / "infra/keycloak/realm.json").read_text())
    owner = next(u for u in realm["users"] if u["username"] == "identity-admin")
    assert owner["clientRoles"] == {"realm-management": ["realm-admin"]}
    assert not owner.get("realmRoles")
    provider = realm["components"]["org.keycloak.keys.KeyProvider"][0]
    assert provider["config"]["keySize"] == ["4096"]
