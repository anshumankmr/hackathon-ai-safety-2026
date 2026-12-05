# Miniature AI data centre

```mermaid
flowchart LR
  user[Local client] --> gateway[Nginx localhost:8080]
  gateway --> kc[Keycloak]
  gateway --> api[Registry and job API]
  gateway --> infer[Inference API]
  gateway --> audit[Audit API]
  worker[Training worker] --> api
  worker --> s3[MinIO]
  infer --> s3
  api --> s3
  api --> db[PostgreSQL]
  infer --> db
  worker --> db
  audit --> db
  api --> audit
  infer --> audit
  worker --> audit
  s3 --> audit
  prom[Prometheus] --> api
  prom --> infer
  prom --> audit
```

Two Nginx gateways publish loopback ports: 8080 for workload APIs and 8081 for the authenticated Keycloak testbed administration console. The edge network connects gateway and identity provider. The application network connects gateway, APIs, identity and worker. The internal data network connects workloads to MinIO and PostgreSQL. The internal monitoring network connects Prometheus and instrumented APIs. Networks segment reachability; containers attached to multiple networks remain trusted components, not network firewalls.

Keycloak signs RS256 access tokens using an explicit RSA-4096 provider with fixed external issuer `http://localhost:8080/auth/realms/testbed`. Applications retrieve keys through the internal address and validate issuer, audience `testbed-api`, signature and expiry. Users use the disposable direct password grant for local tests; service accounts use client credentials. Browser applications should use authorization code with PKCE instead. Dedicated realm browser-login, token/discovery/key and static-resource endpoints are proxied; master realm administration is blocked. Keycloak testbed administration is available only through the separate authenticated admin gateway; the workload gateway rejects admin routes.

The inference API has read-only model object credentials and a read-only registry DB login. The control API has model read credentials for independent registration validation and a scoped metadata DB login. The worker alone can write model artifacts, datasets and checkpoints, and claims queued jobs with row locking. Its Keycloak service account can register completed artifacts but cannot submit jobs or infer. Human tokens are never exchanged for S3 root access, and no endpoint returns artifacts or presigned URLs. Object keys are generated server side. Registry rows pin the S3 VersionId and SHA-256 digest; every load verifies the exact version before ONNX Runtime parses it. Registration accepts only a job ID, independently checks its expected digest, version and size, and validates the ONNX graph. A compromised trainer can generate another model; hashes prove identity, not model safety.

PostgreSQL has separate Keycloak, control, worker, inference and audit logins. Audit insertion uses a collector-specific login. Read-only audit retrieval runs through the collector with auditor JWT authorization. The collector accepts application events with a separate ingestion secret and MinIO events with a different webhook secret, sanitizes an allowlist of fields and never stores raw request bodies, headers or tokens. Events are durable in PostgreSQL and JSON on stdout. Correlation IDs propagate through requests, queued jobs and registration. Keycloak logs login errors and events; the public token proxy additionally records sanitized authentication decisions, including client credentials grants. MinIO sends native access events to the collector. Audit webhook delivery is not a transactional, tamper-proof ledger.

Prometheus uses a monitoring-only bearer credential, separate from workload JWTs, and cannot be reached through the gateway. Python metrics include request counts, process CPU and resident memory. Keycloak, PostgreSQL and MinIO health checks run inside their containers. Full-container memory is measured using `docker stats` rather than inferred from Python metrics. No Docker socket, host filesystem, real credentials or external model downloads are used. Configuration is copied into images; data resides in named Docker volumes.

Memory limits total under 4 GiB for normal long-running services; this is a budget, not a measurement. The disposable test runner adds its own memory. Images and Python dependencies are version pinned; platform-specific image digests and transitive dependency hashes are not locked. Startup requires registry/package network access; model generation and runtime need no Internet access.

Development HTTP, static synthetic passwords and Keycloak development mode are intentional for an isolated local lab. This is not a production deployment or a multi-tenant hostile-container boundary. Initializers temporarily use root storage/DB credentials; workloads never receive these. Database and storage administrators can alter evidence, and there is no HSM, host hardening, TLS or disaster recovery guarantee.

## Upstream image reproducibility

The tested registry paths for prebuilt MinIO server/client releases were unavailable. Both are therefore built from fixed upstream Git release tags in multi-stage Dockerfiles; runtime images contain only the compiled binaries and CA certificates. The server uses the October 2025 security release, and the mc client uses March 2025. First build requires Go module downloads and substantially more time/disk than runtime. Pinning source commits and image digests, vendoring Go modules and mirroring build inputs would improve long-term reproducibility. These archived upstream components must remain confined to this disposable lab.

The random seed fixes synthetic inputs and training initialization. Floating-point results can vary across CPU/BLAS implementations; the registry records the digest of the artifact actually produced on that platform. Compare hashes within the same pinned platform when requiring byte-for-byte reproducibility.


## Identity administration extension

See [ADMIN.md](ADMIN.md) for native UI access, non-destructive migration of existing realm volumes, token issuance, RSA-4096 configuration and bounded offline-JWT revocation semantics. Identity administration is an intentionally privileged, separate trust boundary. Native browser login/token events and realm administration events are available in Keycloak; `/v1/auth/token` also records sanitized grant decisions in the application audit store. No post-quantum operation is claimed.
