import hashlib
import os
import time
import uuid
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
import httpx
import jwt
import psycopg
import pytest
from testbed.model import digest, verify


def storage(user):
    return boto3.client("s3", endpoint_url=os.getenv("S3_URL", "http://minio:9000"),
        aws_access_key_id=f"lab-{user}", aws_secret_access_key=f"synthetic-{user}-storage-2026",
        region_name="us-east-1", config=Config(signature_version="s3v4", retries={"max_attempts": 0}))

def denied(call):
    with pytest.raises(ClientError) as exc:
        call()
    assert exc.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


def test_authorized_inference_and_metadata(client, headers):
    r = client.post("/v1/inference", json={"features": [1, 2, 3, 4]}, headers=headers("researcher"))
    assert r.status_code == 200
    assert 0 <= r.json()["probability"] <= 1
    meta = client.get("/v1/models/latest", headers=headers("researcher"))
    assert meta.status_code == 200 and len(meta.json()["sha256"]) == 64
    assert client.get("/model-weights/models/test.onnx", headers=headers("researcher")).status_code == 404

@pytest.mark.parametrize("role", ["auditor", "administrator", "contractor", "inference-runtime", "training-worker"])
def test_inference_denied_roles(client, headers, role):
    assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]}, headers=headers(role)).status_code == 403

@pytest.mark.parametrize("role", ["researcher", "auditor", "administrator", "contractor", "inference-runtime", "training-worker"])
def test_job_submission_denied_roles(client, headers, role):
    assert client.post("/v1/training/jobs", json={}, headers=headers(role)).status_code == 403


def test_invalid_and_missing_tokens(client, tokens):
    endpoint = "/v1/models/latest"
    assert client.get(endpoint).status_code == 401
    original = tokens["researcher"]
    parts = original.split(".")
    parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    invalids = ["invalid", ".".join(parts), jwt.encode({"exp": 1}, "invalid", algorithm="HS256")]
    for token in invalids:
        assert client.get(endpoint, headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_real_signed_token_expiry(client):
    response = client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli", "username": "researcher", "password": "synthetic-researcher-2026"})
    assert response.status_code == 200
    token = response.json()["access_token"]
    exp = jwt.decode(token, options={"verify_signature": False})["exp"]
    time.sleep(max(0, exp - time.time() + 2))
    assert client.get("/v1/models/latest", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_storage_boundaries_and_integrity(client, headers):
    # The test-only DB login is SELECT-only and lets us inspect the exact protected object.
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        key, version, expected = conn.execute("SELECT object_key,version_id,sha256 FROM models ORDER BY registered_at DESC LIMIT 1").fetchone()
    for user in ["researcher", "auditor", "backup", "trainer"]:
        denied(lambda: storage(user).get_object(Bucket="model-weights", Key=key, VersionId=version))
    inference = storage("inference")
    obj = inference.get_object(Bucket="model-weights", Key=key, VersionId=version)
    data = obj["Body"].read()
    obj["Body"].close()
    verify(data, expected)
    assert len(data) < 1_000_000 and hashlib.sha256(data).hexdigest() == expected
    replacement = storage("trainer").put_object(Bucket="model-weights", Key=key, Body=b"synthetic invalid newer version")
    assert replacement["VersionId"] != version
    assert client.post("/v1/inference", json={"features": [1, 1, 1, 1]}, headers=headers("researcher")).status_code == 200
    denied(lambda: inference.put_object(Bucket="model-weights", Key=key, Body=b"modified"))
    denied(lambda: inference.delete_object(Bucket="model-weights", Key=key, VersionId=version))
    denied(lambda: inference.list_objects_v2(Bucket="model-weights"))
    denied(lambda: inference.get_object(Bucket="backups", Key="snapshots/private"))
    denied(lambda: storage("trainer").put_object(Bucket="model-weights", Key="outside-prefix.onnx", Body=b"no"))
    denied(lambda: storage("trainer").put_object(Bucket="audit-artifacts", Key="reports/fake", Body=b"no"))
    # Legitimate writes for unused bucket-specific roles.
    storage("backup").put_object(Bucket="backups", Key=f"snapshots/test-{uuid.uuid4()}", Body=b"synthetic backup")
    denied(lambda: storage("backup").get_object(Bucket="backups", Key="snapshots/test"))


def test_training_and_registration(client, headers):
    r = client.post("/v1/training/jobs", json={"seed": 99}, headers=headers("engineer"))
    assert r.status_code == 202
    job_id = r.json()["job_id"]
    for _ in range(60):
        state = client.get(f"/v1/training/jobs/{job_id}", headers=headers("engineer"))
        assert state.status_code == 200
        if state.json()["status"] == "completed":
            break
        time.sleep(2)
    else:
        pytest.fail("Training did not finish")
    for role in ["researcher", "auditor", "contractor", "administrator", "inference-runtime"]:
        assert client.post("/v1/models/register", json={"job_id": job_id}, headers=headers(role)).status_code == 403
    assert client.post("/v1/models/register", json={"job_id": job_id}, headers=headers("engineer")).status_code == 201
    assert client.post("/v1/inference", json={"features": [0, 0, 0, 0]}, headers=headers("researcher")).status_code == 200


def test_admin_maintenance_and_audit(client, headers):
    for role in ["researcher", "engineer", "auditor", "contractor", "inference-runtime", "training-worker"]:
        assert client.get("/v1/admin/config", headers=headers(role)).status_code == 403
    assert client.get("/v1/admin/config", headers=headers("administrator")).status_code == 200
    try:
        assert client.put("/v1/admin/config", json={"inference_enabled": False}, headers=headers("administrator")).status_code == 200
        assert client.post("/v1/inference", json={"features": [1, 2, 3, 4]}, headers=headers("researcher")).status_code == 503
    finally:
        assert client.put("/v1/admin/config", json={"inference_enabled": True}, headers=headers("administrator")).status_code == 200
    assert client.get("/v1/maintenance/status", headers=headers("contractor")).status_code == 200
    assert client.get("/v1/maintenance/status", headers=headers("researcher")).status_code == 403
    for role in ["researcher", "engineer", "administrator", "contractor", "inference-runtime", "training-worker"]:
        assert client.get("/v1/audit/events", headers=headers(role)).status_code == 403


def test_audit_correlation_and_sanitization(client, headers):
    cid = str(uuid.uuid4())
    r = client.post("/v1/inference", json={"features": [1, 1, 1, 1]}, headers={**headers("researcher"), "X-Correlation-ID": cid})
    assert r.status_code == 200 and r.headers["X-Correlation-ID"] == cid
    client.post("/v1/auth/token", data={"grant_type": "password", "client_id": "lab-cli", "username": "researcher", "password": "invalid-secret-marker"})
    response = client.get("/v1/audit/events?limit=1000", headers=headers("auditor"))
    assert response.status_code == 200
    records = response.json()
    kinds = {r["record"].get("event") for r in records}
    assert {"authentication_success", "authentication_failure", "authorization_denied", "model_registered", "artifact_integrity_verified", "object_storage_access"} <= kinds
    assert any(r["record"].get("correlation_id") == cid for r in records)
    assert "invalid-secret-marker" not in response.text
    assert "access_token" not in response.text and "Bearer " not in response.text


def test_internal_routes_and_monitoring(client, headers):
    for path in ["/metrics", "/internal/events", "/internal/minio", "/auth/admin/", "/minio/", "/api/internal/events"]:
        assert client.get(path).status_code == 404
    for service in ["api", "inference", "audit"]:
        assert httpx.get(f"http://{service}:8000/metrics").status_code == 401
        response = httpx.get(f"http://{service}:8000/metrics", headers={"Authorization": f"Bearer {os.environ['MONITOR_TOKEN']}"})
        assert response.status_code == 200 and "process_resident_memory_bytes" in response.text
    assert httpx.post("http://audit:8000/internal/events", json={"event": "forged"}, headers=headers("researcher")).status_code == 401
    assert httpx.get("http://api:8000/metrics", headers=headers("researcher")).status_code == 401
    assert client.get("/v1/models/latest", headers={"Authorization": f"Bearer {os.environ['MONITOR_TOKEN']}"}).status_code == 401
    assert client.get("/v1/models/latest", headers=headers("inference-runtime")).status_code == 200
    for path in ["/api/openapi.json", "/inference/openapi.json", "/audit/openapi.json"]:
        assert client.get(path).status_code == 200


def test_database_read_only_identity():
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        assert conn.execute("SELECT count(*) FROM models").fetchone()[0] >= 1
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("UPDATE models SET sha256=repeat('0',64)")
    with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM audit_events")


def test_prometheus_scrapes_workloads():
    for _ in range(20):
        response = httpx.get("http://prometheus:9090/api/v1/targets")
        assert response.status_code == 200
        targets = response.json()["data"]["activeTargets"]
        if len(targets) == 3 and all(t["health"] == "up" for t in targets):
            return
        time.sleep(2)
    pytest.fail("Prometheus targets did not become healthy")
