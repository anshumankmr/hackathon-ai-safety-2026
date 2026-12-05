# API

Base URL: `http://localhost:8080`. Interactive schemas: `/api/docs`, `/inference/docs`, `/audit/docs`. Swagger's assets load from the default public CDN; the JSON schemas work offline at the corresponding `openapi.json` URLs. Use the canonical routes below for requests. Service-local OpenAPI servers include their documentation prefix; gateway routes also accept those prefixes for the documented operations.

| Method | Route | Permission |
|---|---|---|
| POST | /v1/auth/token | Keycloak token grant |
| GET | /auth/realms/testbed/.well-known/openid-configuration | OIDC discovery |
| GET | /auth/realms/testbed/protocol/openid-connect/certs | Public signing keys |
| POST | /v1/inference | infer |
| GET | /v1/models/latest | metadata |
| POST | /v1/training/jobs | train |
| GET | /v1/training/jobs/{uuid} | train, owner only |
| POST | /v1/models/register | register, owner or worker |
| GET, PUT | /v1/admin/config | configure |
| GET | /v1/maintenance/status | maintenance |
| GET | /v1/audit/events?limit=100 | audit |
| GET | /health | Gateway/API liveness |
| GET | /ready | Inference/registry readiness |

Missing/invalid tokens return 401, forbidden roles 403, other owners' jobs 404, unready artifacts 409, invalid input 422, and unavailable/invalid artifacts 503. Inference accepts exactly four finite floats. Registration accepts only a job UUID; artifact keys, hashes and versions cannot be provided by the caller. Job status is queued, running, artifact_ready or completed. The one local worker retries interrupted jobs; there is no scheduling, cancellation or retry budget.

```sh
TOKEN=$(curl -fsS http://localhost:8080/v1/auth/token \
  -d grant_type=password -d client_id=lab-cli \
  -d username=researcher -d password=synthetic-researcher-2026 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
curl -fsS http://localhost:8080/v1/inference \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"features":[1,2,3,4]}'
```

Other users: engineer, auditor, administrator, contractor, each with password `synthetic-<username>-2026`. Tokens expire after 120 seconds. Service clients are `training-worker` and `inference-runtime`, with secrets `synthetic-<client-id>-2026`, using `grant_type=client_credentials`. These are disposable credentials. Never reuse them elsewhere. No realm admin user is created.

Engineers submit `{"seed":42}` to `/v1/training/jobs` and poll the returned UUID. The worker automatically registers the generated artifact; an engineer can repeat registration idempotently for their completed job. Administrators can PUT `{"inference_enabled":false}` or `true` to `/v1/admin/config`.

Responses include a UUID `X-Correlation-ID`; clients can send their own UUID. Other values are replaced. Metrics and audit ingestion endpoints are reachable only internally and are never proxied. Internal `/metrics` requires the monitoring bearer token. Prometheus's status API can be checked with `docker-compose exec api python -c 'import httpx; print(httpx.get("http://prometheus:9090/api/v1/targets").json())'`.
