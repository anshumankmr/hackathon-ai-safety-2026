import hmac
import os
import uuid
from typing import Annotated
import httpx
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from prometheus_client import Counter, generate_latest, CONTENT_TYPE_LATEST
from . import auth
from .common import audit, correlation, db, s3, new_correlation
from .config import MODE, KEYCLOAK
from .model import MAX_BYTES, predict, verify

app = FastAPI(title=f"AI Testbed {MODE}", version="0.1.0", root_path=os.getenv("ROOT_PATH", ""))
requests = Counter("testbed_requests_total", "HTTP outcomes", ["service", "status"])

@app.middleware("http")
async def observe(request: Request, call_next):
    cid = new_correlation(request.headers.get("X-Correlation-ID"))
    context = correlation.set(cid)
    try:
        response = await call_next(request)
        response.headers["X-Correlation-ID"] = cid
        requests.labels(MODE, str(response.status_code)).inc()
        # Only route templates: never log user supplied URLs, query strings or bodies.
        if request.url.path not in {"/health", "/ready", "/metrics", "/internal/events", "/internal/minio"}:
            route = request.scope.get("route")
            name = getattr(route, "path", "unmatched")
            if MODE == "audit":
                store_event({"event": "api_request", "service": MODE, "correlation_id": cid,
                             "route": name, "status": response.status_code})
            else:
                audit("api_request", route=name, status=response.status_code)
                if response.status_code in {401, 403}:
                    audit("authorization_denied", route=name, status=response.status_code, actor=getattr(request.state, "actor", "anonymous"))
                elif request.headers.get("authorization") and response.status_code < 400:
                    audit("authorization_allowed", route=name, status=response.status_code, actor=getattr(request.state, "actor", "anonymous"))
        return response
    finally:
        correlation.reset(context)

def secret_matches(header, env):
    expected = os.environ.get(env, "")
    return bool(expected) and hmac.compare_digest(header or "", f"Bearer {expected}")

@app.get("/health")
def health():
    return {"status": "alive", "service": MODE}

@app.get("/ready")
def ready():
    try:
        with db() as conn:
            conn.execute("SELECT 1")
        if MODE == "inference":
            metadata()
        return {"status": "ready"}
    except Exception:
        raise HTTPException(503, "Dependencies not ready") from None

@app.get("/metrics", include_in_schema=False)
def metrics(authorization: str | None = Header(None)):
    if not secret_matches(authorization, "MONITOR_TOKEN"):
        raise HTTPException(401, "Monitoring credential required")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

class Features(StrictModel):
    features: Annotated[list[Annotated[float, Field(allow_inf_nan=False)]], Field(min_length=4, max_length=4)]

class JobRequest(StrictModel):
    seed: int = Field(default=42, ge=0, le=2**31 - 1)

class Registration(StrictModel):
    job_id: uuid.UUID

class Settings(StrictModel):
    inference_enabled: bool

def metadata():
    with db() as conn:
        row = conn.execute("SELECT * FROM models ORDER BY registered_at DESC, job_id DESC LIMIT 1").fetchone()
    if not row:
        raise HTTPException(503, "Initial model is not registered yet")
    return row

def load_artifact(row):
    try:
        obj = s3().get_object(Bucket="model-weights", Key=row["object_key"], VersionId=row["version_id"])
        try:
            data = obj["Body"].read(MAX_BYTES + 1)
        finally:
            obj["Body"].close()
        verify(data, row["sha256"])
        audit("artifact_integrity_verified", job_id=str(row["job_id"]))
        return data
    except (ValueError, BotoCoreError, ClientError):
        audit("artifact_integrity_failed", job_id=str(row["job_id"]))
        raise HTTPException(503, "Protected artifact unavailable or invalid") from None

if MODE == "inference":
    @app.get("/v1/models/latest")
    def model_info(claims=Depends(auth.require("metadata"))):
        row = metadata()
        return {k: row[k] for k in ["job_id", "sha256", "version_id", "registered_at"]}

    @app.post("/v1/inference")
    def inference(body: Features, claims=Depends(auth.require("infer"))):
        with db() as conn:
            enabled = conn.execute("SELECT inference_enabled FROM settings WHERE id=1").fetchone()["inference_enabled"]
        if not enabled:
            raise HTTPException(503, "Inference disabled by administrator")
        row = metadata()
        probability = predict(load_artifact(row), body.features)
        return {"probability": probability, "label": int(probability >= .5), "model_version": row["version_id"]}

if MODE == "api":
    @app.post("/v1/auth/token")
    async def token(request: Request):
        # A constrained token endpoint proxy; token responses are never audited verbatim.
        if len(await request.body()) > 8192:
            raise HTTPException(413, "Request too large")
        async with httpx.AsyncClient(timeout=10) as client:
            result = await client.post(f"{KEYCLOAK}/realms/testbed/protocol/openid-connect/token",
                content=await request.body(), headers={"Content-Type": "application/x-www-form-urlencoded"})
        audit("authentication_success" if result.status_code == 200 else "authentication_failure", status=result.status_code)
        return Response(result.content, status_code=result.status_code, media_type="application/json",
                        headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    @app.post("/v1/training/jobs", status_code=202)
    def submit(body: JobRequest, claims=Depends(auth.require("train"))):
        job = uuid.uuid4()
        with db() as conn:
            conn.execute("INSERT INTO jobs(id,owner,seed,correlation_id) VALUES (%s,%s,%s,%s)",
                         (job, claims["sub"], body.seed, correlation.get()))
        audit("training_queued", job_id=str(job), actor=claims["sub"])
        return {"job_id": job, "status": "queued"}

    @app.get("/v1/training/jobs/{job_id}")
    def status(job_id: uuid.UUID, claims=Depends(auth.require("train"))):
        with db() as conn:
            row = conn.execute("SELECT id,status,created_at FROM jobs WHERE id=%s AND owner=%s", (job_id, claims["sub"])).fetchone()
        if not row:
            raise HTTPException(404, "Job not found")
        return row

    @app.post("/v1/models/register", status_code=201)
    def register(body: Registration, claims=Depends(auth.require("register"))):
        with db() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id=%s", (body.job_id,)).fetchone()
            if not row or row["status"] not in {"artifact_ready", "completed"}:
                raise HTTPException(409, "Job artifact not ready")
            roles = claims.get("realm_access", {}).get("roles", [])
            if "ML Engineer" in roles and row["owner"] != claims["sub"]:
                raise HTTPException(403, "Job belongs to another principal")
            load_artifact({**row, "job_id": row["id"]})
            conn.execute("INSERT INTO models(job_id,object_key,version_id,sha256) VALUES (%s,%s,%s,%s) ON CONFLICT(job_id) DO NOTHING",
                         (row["id"], row["object_key"], row["version_id"], row["sha256"]))
            conn.execute("UPDATE jobs SET status='completed' WHERE id=%s", (body.job_id,))
        audit("model_registered", job_id=str(body.job_id), actor=claims["sub"])
        return {"job_id": body.job_id, "sha256": row["sha256"], "version_id": row["version_id"]}

    @app.get("/v1/admin/config")
    def get_config(claims=Depends(auth.require("configure"))):
        with db() as conn:
            return conn.execute("SELECT inference_enabled FROM settings WHERE id=1").fetchone()

    @app.put("/v1/admin/config")
    def set_config(body: Settings, claims=Depends(auth.require("configure"))):
        with db() as conn:
            conn.execute("UPDATE settings SET inference_enabled=%s WHERE id=1", (body.inference_enabled,))
        audit("configuration_updated", actor=claims["sub"])
        return body

    @app.get("/v1/maintenance/status")
    def maintenance(claims=Depends(auth.require("maintenance"))):
        return {"service": "cooling-simulator", "status": "nominal", "scope": "assigned-cooling-maintenance"}

SAFE_FIELDS = {"event", "service", "correlation_id", "route", "status", "job_id", "actor"}

def store_event(record):
    clean = {k: str(v)[:200] for k, v in record.items() if k in SAFE_FIELDS}
    with db() as conn:
        conn.execute("INSERT INTO audit_events(record) VALUES (%s::jsonb)", (__import__("json").dumps(clean),))
    __import__("logging").info(__import__("json").dumps(clean))

def storage_correlation(body):
    for key, value in body.get("requestHeader", {}).items():
        if key.lower() == "x-correlation-id":
            return new_correlation(value[0] if isinstance(value, list) else value)
    return str(body.get("requestID", "storage"))[:100]

if MODE == "audit":
    @app.post("/internal/events", include_in_schema=False, status_code=202)
    async def receive(request: Request, authorization: str | None = Header(None)):
        if not secret_matches(authorization, "AUDIT_TOKEN"):
            raise HTTPException(401)
        if len(await request.body()) > 4096:
            raise HTTPException(413)
        body = await request.json()
        if not isinstance(body, dict):
            raise HTTPException(422)
        store_event(body)
        return {"accepted": True}

    @app.post("/internal/minio", include_in_schema=False, status_code=202)
    async def minio_event(request: Request, authorization: str | None = Header(None)):
        if not secret_matches(authorization, "MINIO_AUDIT_TOKEN"):
            raise HTTPException(401)
        if len(await request.body()) > 131072:
            raise HTTPException(413)
        body = await request.json()
        api = body.get("api", {})
        store_event({"event": "object_storage_access", "service": "minio",
                     "route": api.get("name", "unknown"), "status": api.get("statusCode", "unknown"),
                     "correlation_id": storage_correlation(body)})
        return {"accepted": True}

    @app.get("/v1/audit/events")
    def events(limit: int = 100, claims=Depends(auth.require("audit"))):
        if not 1 <= limit <= 1000:
            raise HTTPException(422, "limit must be 1..1000")
        with db() as conn:
            return conn.execute("SELECT id,created_at,record FROM audit_events ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
