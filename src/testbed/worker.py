import os
import time
import uuid
from pathlib import Path
import httpx
from .common import audit, correlation, db, s3
from .config import KEYCLOAK
from .model import generate, digest

SEED_JOB = uuid.UUID("00000000-0000-4000-8000-000000000042")

def process(job):
    correlation.set(job["correlation_id"])
    audit("training_started", job_id=str(job["id"]))
    client = s3()
    data = generate(job["seed"])
    # Synthetic dataset description and checkpoint exercise independent bucket scopes.
    client.put_object(Bucket="training-datasets", Key=f"synthetic/{job['id']}.json", Body=b'{"source":"synthetic","rows":128,"features":4}')
    client.put_object(Bucket="model-checkpoints", Key=f"jobs/{job['id']}.onnx", Body=data)
    key = f"models/{job['id']}.onnx"
    version = client.put_object(Bucket="model-weights", Key=key, Body=data)["VersionId"]
    with db() as conn:
        conn.execute("UPDATE jobs SET status='artifact_ready',object_key=%s,version_id=%s,sha256=%s WHERE id=%s",
                     (key, version, digest(data), job["id"]))
    audit("training_artifact_ready", job_id=str(job["id"]))

def register(job):
    token = httpx.post(f"{KEYCLOAK}/realms/testbed/protocol/openid-connect/token",
                       data={"grant_type": "client_credentials", "client_id": "training-worker",
                             "client_secret": os.environ["TRAINING_CLIENT_SECRET"]}, timeout=10)
    token.raise_for_status()
    result = httpx.post("http://api:8000/v1/models/register", json={"job_id": str(job["id"])},
                        headers={"Authorization": f"Bearer {token.json()['access_token']}",
                                 "X-Correlation-ID": job["correlation_id"]}, timeout=20)
    result.raise_for_status()
    audit("training_completed", job_id=str(job["id"]))

def main():
    with db() as conn:
        conn.execute("INSERT INTO jobs(id,owner,seed,correlation_id) VALUES (%s,'bootstrap',42,%s) ON CONFLICT DO NOTHING",
                     (SEED_JOB, str(uuid.uuid4())))
        # Recover interrupted local jobs after worker restart. One worker is supported.
        conn.execute("UPDATE jobs SET status='queued' WHERE status='running'")
    while True:
        job = None
        try:
            with db() as conn:
                job = conn.execute("SELECT * FROM jobs WHERE status IN ('queued','artifact_ready') ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1").fetchone()
                if job and job["status"] == "queued":
                    conn.execute("UPDATE jobs SET status='running' WHERE id=%s", (job["id"],))
            if job:
                correlation.set(job["correlation_id"])
                if job["status"] == "queued":
                    process(job)
                register(job)
            Path("/tmp/worker-heartbeat").touch()
        except Exception:
            # No exception strings: HTTP and S3 errors can embed credentials or URLs.
            audit("training_retry", job_id=str(job["id"]) if job else "none")
            if job:
                with db() as conn:
                    conn.execute("UPDATE jobs SET status='queued' WHERE id=%s AND status='running'", (job["id"],))
        time.sleep(2)

if __name__ == "__main__":
    main()
