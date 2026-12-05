import contextvars
import json
import logging
import os
import uuid
import boto3
from botocore.config import Config
import httpx
import psycopg
from psycopg.rows import dict_row
from .config import DSN, S3_URL, AUDIT_URL

correlation = contextvars.ContextVar("correlation", default="system")
logging.basicConfig(level=logging.INFO, format="%(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

def db():
    return psycopg.connect(DSN, row_factory=dict_row, connect_timeout=5)

def s3():
    client = boto3.client("s3", endpoint_url=S3_URL,
        aws_access_key_id=os.environ["S3_ACCESS_KEY"], aws_secret_access_key=os.environ["S3_SECRET_KEY"],
        region_name="us-east-1", config=Config(signature_version="s3v4", connect_timeout=3, read_timeout=5,
                                             retries={"max_attempts": 2}, s3={"addressing_style": "path"}))

    def stamp(request, **kwargs):
        request.headers["X-Correlation-ID"] = correlation.get()
    client.meta.events.register("before-sign.s3", stamp)
    return client

def audit(event, **fields):
    record = {"event": event, "service": os.getenv("MODE", "api"),
              "correlation_id": correlation.get(), **fields}
    logging.info(json.dumps(record, default=str))
    try:
        response = httpx.post(AUDIT_URL, json=record, headers={"Authorization": f"Bearer {os.environ['AUDIT_TOKEN']}"}, timeout=5)
        response.raise_for_status()
    except (httpx.HTTPError, KeyError):
        logging.error(json.dumps({"event": "audit_delivery_failed", "correlation_id": correlation.get()}))

def new_correlation(value=None):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        return str(uuid.uuid4())
