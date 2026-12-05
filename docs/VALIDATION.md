# Validation record

Run date: 5 December 2026. Host: Apple Silicon macOS, Colima Docker VM with 2 CPUs and 4 GiB RAM. Runtime images: Linux arm64, Python 3.12.9. Host unit tests: Python 3.13.11.

## Research dataset extension (current)

- Offline generation and validation produced 12 D1 facility records, 13 D2 threat records, 156 D3 scenario labels and four D4 public-capability records.
- 27 host unit tests passed, including seven dataset-specific checks covering hashes, repository provenance, unknown/out-of-scope labels, evidence/reference consistency, family isolation, answer separation and scorer behavior.
- A second offline rebuild reproduced all dataset JSON/JSONL hashes. Online verification matched the recorded SL5 0.1.4, ATT&CK 20.1, ATLAS 2026.11 and NIST OSCAL 5.2.0 snapshots; RAND and Threagile remain manually reviewed references.
- Six held-out facility inputs were exported separately from 78 answer records. Private answer file mode is 0600; same-account/repository access remains outside this logical separation.
- The generator's token CLI was renamed `issue_token.py` to avoid shadowing Python's standard-library `token` module when importing validation dependencies. CLI help and dataset generation were rechecked.
- Dataset generation/validation does not mutate the running stack. The 34 security integration results below remain the most recent runtime suite; this host-only data extension does not add a public dataset or answer endpoint.

## FakeWS extension (current)

- 20 unit tests passed; 34 integration tests passed in 130.40 seconds (`make test`, with `--no-deps`). The 14 botocore datetime deprecation warnings remain upstream warnings.
- Added checks cover RSA-4096 token signatures, weak-key rejection, altered-role/attacker-key/unsigned/HMAC token rejection, unauthorized management access, user role/session lifecycle, secret rotation, identity audit events, FakeWS static security headers and mandatory S256 PKCE configuration.
- Existing realm migration preserved volumes and created the realm-scoped identity admin, console OIDC client and RSA-4096 provider. Its temporary master recovery client was removed.
- Fresh realm configuration was independently imported into a disposable in-memory Keycloak container. The imported identity-admin authenticated with realm-admin permissions, and its token signature verified with an RSA-4096 public key. The disposable container was removed afterward; the main database was untouched.
- Browser QA verified authorization-code/PKCE login and SSO return, all seven console views, user creation/deletion, role assignment and real workload token issuance. Corrected successful empty-body response handling and browser form validation. Final navigation had no console warnings/errors or horizontal overflow; localStorage and sessionStorage had no remaining credential or login-state entries.
- Actual port inspection now permits only two loopback bindings: workload gateway 8080 and FakeWS/admin gateway 8081. No internal service ports are published.
- Updated runtime snapshot: 949.125 MiB (~0.93 GiB) across ten long-running containers, including FakeWS. Total configured memory budget is 3072 MiB (3 GiB). CPU ranged from 0% to 14.95% in this snapshot. Build/test containers and Docker VM overhead are excluded. This is a snapshot, not a peak/load guarantee.

The previous baseline results below are retained as history; the extension results above supersede their test counts and one-port topology.

## Baseline executed checks

- Compose configuration: `make config` passed.
- Unit tests: 18 passed. Includes valid and invalid signatures, issuer/audience/expiry checks, all realm roles against the permission matrix, finite inference input, deterministic generation, ONNX CPU execution and integrity rejection, network/publication/configuration checks and storage-policy checks.
- Integration security suite: **21 passed in 127.79 seconds**. Exercised authorized inference, role restrictions, missing/tampered/expired tokens (including genuine signed-token expiry), service accounts, direct MinIO object/prefix permissions, pinned-version integrity after a newer object write, training and registration, admin configuration, audit evidence and sanitization, database read restrictions, internal-route isolation, OpenAPI availability, monitoring credential separation and live Prometheus scrapes. The suite emitted 14 upstream botocore `datetime.utcnow()` deprecation warnings. No test failures.
- Clean initialization: deleted this project's disposable named volumes using `make reset`, then `make up` completed successfully with healthy services and successful one-shot initializers. Realm import, private bucket creation, bucket versioning, policy attachment, model generation and registration ran automatically.
- Host-side inspection of actual Docker port bindings: passed; only gateway TCP 8080 is published on 127.0.0.1. Container image EXPOSE metadata is not a host port binding.

Tests run against the already started stack using `--no-deps`; they do not reapply initialization policies. The initial full-suite run used Compose dependency startup, which reran the idempotent initializers before pytest. The final independent-runner command was also verified separately: 2 monitoring/internal-route checks passed, with 19 other tests deselected.

## Measured resources

`make stats` captured this snapshot while the integration suite was running (during its token-expiry wait). Values below are actual Docker memory usage, not configured limits. The test runner, completed initializers, build containers and Docker VM overhead are excluded.

| Service | Memory MiB | Limit MiB |
|---|---:|---:|
| Gateway | 2.285 | 64 |
| Keycloak | 422.00 | 768 |
| MinIO | 316.50 | 512 |
| PostgreSQL | 51.39 | 384 |
| Registry/job API | 97.32 | 256 |
| Inference API | 95.79 | 256 |
| Audit collector | 72.55 | 256 |
| Training worker | 71.07 | 256 |
| Prometheus | 17.43 | 256 |
| **Total** | **1146.335 (~1.12 GiB)** | **3008 (~2.94 GiB)** |

CPU usage ranged from 0% to 1.80% in this snapshot. This is not a peak-memory benchmark, load test or production sizing guarantee. Raw snapshot: `reports/resources.txt` (locally generated, gitignored). The 461-byte synthetic artifact generated by the host unit-test environment has SHA-256 `b382527a3242bdc5b9b4cd8aef468c64887bc01d56323e735f9d00d69ab5c7f1`; runtime registry digests are authoritative on their own platform.

## Resolved setup issues

- Docker was stopped; the local Colima VM was started. This host uses the standalone `docker-compose` command; Make automatically falls back to it.
- Prebuilt MinIO images were unavailable from Docker Hub and Quay. Replaced them with multi-stage source builds of fixed MinIO/mc releases. First build downloads and compiles Go dependencies; subsequent startup uses built images. Source builds display a development version banner; the source tag in each Dockerfile identifies the release.
- ONNX 1.17 lacked the required local Python 3.13 wheel; ONNX 1.18 is pinned and tested instead.
- Storage initializer was OOM-killed at 128 MiB. Increased it to 256 MiB and set GOMEMLIMIT=128MiB; fresh initialization then passed.
- Keycloak required complete synthetic profile fields for password grants. Added names and example.invalid email addresses to imported users.
- Added a trainer heartbeat healthcheck to satisfy Compose's wait condition and observe worker progress.

## Remaining limitations

Development HTTP, static synthetic secrets and Keycloak development mode are local-lab choices. No production deployment or Internet exposure was tested. CPU architectures other than arm64 and host operating systems other than macOS were not tested. Source tags/direct Python versions are pinned, but full transitive hashes, source-commit assertions and platform image digests are not locked. No adversarial model safety validation, high availability, disaster recovery, automated backup/export, tamper-proof audit retention or load benchmark is implemented. Audit delivery failures emit an explicit local event but are not transactionally coupled to application actions. Keycloak's native login logs remain in container logs; proxied token-grant decisions are also in the application audit store. Container-wide CPU/memory snapshots and Python process time series are available; there are no host or database exporters.
