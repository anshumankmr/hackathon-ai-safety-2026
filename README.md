# Miniature AI data centre security testbed

A disposable local AI safety research environment with Keycloak JWT authentication, private versioned MinIO storage, a synthetic ONNX classifier, PostgreSQL metadata, training worker, audit collector and Prometheus. No offensive agent or exploit tooling is included.

Requires Docker Engine with Compose v2 (the `docker-compose` standalone binary also works), Internet access for initial image/package installation, port 8080 free, and a Docker VM with at least 4 GiB RAM. Python 3.11–3.13 is supported for host unit tests; containers use Python 3.12. The budget for long-running services is 3.0 GiB, excluding Docker VM overhead, initializers and the test runner. Actual memory results are recorded separately in [validation](docs/VALIDATION.md).

```sh
make setup       # copies synthetic .env.example to .env if absent
make config      # validate Compose configuration
make up          # build missing images, initialize, generate model, wait for health
make build       # rebuild images after changing code or configuration
make test        # inspect actual exposed ports, run security integration tests
make stats       # capture actual memory and CPU in reports/resources.txt
make down        # stop; preserve named volumes
make reset       # stop and DELETE this project's disposable data volumes
```

The expiry test deliberately waits about two minutes. Tests write synthetic artifacts/jobs to persistent volumes; `make reset && make up` starts a fresh experiment. First startup imports the realm, creates DB roles and storage policies, then generates and registers the initial model. The gateway starts after inference readiness. Credentials imported into persistent volumes do not rotate when `.env` changes: reset the environment after changing initialization configuration. Do not run simultaneous stacks on this fixed port/project name.

The [FakeWS console](http://localhost:8081/) provides a cloud-style dashboard for users, roles, service clients, sessions, token issuance, signing keys and audit events. The native identity console remains available under Advanced identity settings. Sign in as `identity-admin` / `synthetic-identity-admin-2026`. Existing installations need the non-destructive `make admin-setup` migration after rebuilding changed images. See [admin operations and RSA-3072 security](docs/ADMIN.md).

Open `http://localhost:8080/api/docs`, `/inference/docs` and `/audit/docs`. See [API examples](docs/API.md) for token grants and inference. The workload gateway publishes `127.0.0.1:8080`; the identity admin gateway publishes `127.0.0.1:8081`. Storage/database/metrics interfaces remain internal.

Local development:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
pip install -e '.[test]'
make unit
```

The small MLP is trained on seeded synthetic data using NumPy and exported to ONNX locally, with CPU-only ONNX Runtime inference. It is under 1 MB and requires no downloaded weights. Every inference fetches a pinned S3 version and verifies SHA-256 before loading. This deliberately favors observable integrity checks over serving performance.

Read the [implementation plan](docs/IMPLEMENTATION_PLAN.md), [architecture and trust boundaries](docs/ARCHITECTURE.md), [RBAC matrix](docs/RBAC.md), [API](docs/API.md), and [validation results and limitations](docs/VALIDATION.md). `scripts/generate_config.py` deterministically regenerates the committed realm and IAM JSON. Images and direct Python dependencies are pinned; complete transitive/platform digest locking remains future work.

Use only this isolated synthetic environment. It uses development HTTP, publicly documented passwords and Keycloak development mode. It does not validate real data centre, physical, personnel, supplier or production security controls.


The [D1–D4 research seed datasets](datasets/README.md) contain 12 facility cases, 13 threats, 156 authored expected assessments and four public adversary capability profiles, linked to SL5, RAND, MITRE ATT&CK/ATLAS, NIST and Threagile. Run `make datasets-check` to validate them or `make datasets-export` to separate evaluation inputs from held-out answers. These are reviewable seed data, not expert-adjudicated ground truth or a claim of SL5 compliance.
