# AI-DC Sentinel research repository

This repository contains two related but distinct research components: a disposable AI data-centre software security testbed, and the AI-DC Sentinel threat-modelling datasets and evaluation scaffold. It also contains an experimental symbolic attack-path planning harness. The attack-path harness does not execute exploits and is not yet an evaluated LLM system.

The local testbed uses Keycloak JWT authentication, private versioned MinIO storage, a synthetic ONNX classifier, PostgreSQL metadata, a training worker, an audit collector and Prometheus. No offensive agent or exploit tooling is included.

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

The [FakeWS console](http://localhost:8081/) provides a cloud-style dashboard for users, roles, service clients, sessions, token issuance, signing keys and audit events. The native identity console remains available under Advanced identity settings. Sign in as `identity-admin` / `synthetic-identity-admin-2026`. Existing installations need the non-destructive `make admin-setup` migration after rebuilding changed images. See [admin operations and RSA-4096 security](docs/ADMIN.md).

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


The [D1–D4 research seed datasets](datasets/README.md) contain 12 facility cases, 13 threats, 156 authored expected assessments and four public adversary capability profiles, linked to SL5, RAND, MITRE ATT&CK/ATLAS, NIST and Threagile. They are reviewable seed data, not expert-adjudicated ground truth or a claim of SL5 compliance. Run `make datasets-check` to validate them or `make datasets-export` to separate evaluation inputs from held-out answers.

## AI-DC Sentinel architecture scaffold

This repository is the research foundation for **Adversary-Informed AI Data Centre Threat Modelling**. The architecture, module responsibilities, ownership boundaries, safety limits and dataset versioning rules are documented in [docs/architecture/architecture.md](docs/architecture/architecture.md).

The scaffold provides typed Pydantic records, YAML and JSONL readers, validated configuration, deterministic seed setup, and JSON structured logging. `src/knowledge_base/` ingests the six configured public sources; `src/taxonomy/` validates the source-linked taxonomy; `src/retrieval/` provides offline lexical retrieval; `src/verifier/` includes evidence checks and a deterministic, source-backed applicability engine; `src/evaluation/` and `src/experiments/` provide scoring and a deterministic lab-evidence pipeline. `src/generator/` generates reproducible synthetic AIDCSB FacilityManifest records; `src/models/` does not yet implement the intended LLM reasoning system. The local testbed's small synthetic ONNX model is separate from that research model and is not used to claim threat-modelling performance.

Evaluate generated facilities with `python -m src.verifier.applicability_cli`. Rules and their source/control provenance are in `rules/applicability_rules.yaml`; results use `APPLICABLE`, `NOT_APPLICABLE` or `UNKNOWN` and do not use an LLM to create labels.

The taxonomy files define an initial unified set of internal threat categories and source-linked control/reference mappings. Validate them with `python -m src.taxonomy.cli`; mapping rationales and confidence values are analyst judgments, not official cross-framework mappings. The applicability and simulation rule files are likewise analyst authored. Dataset release and provenance conventions are in the architecture document.

Install development dependencies with `python -m pip install -e '.[dev,pdf]'`. Run offline unit and ingestion checks with `pytest`; Docker integration checks run separately with `make test`.

## Security reference ingestion

Source-specific local importers, formats, source mapping rules, and provenance outputs are described in [knowledge_base/README.md](knowledge_base/README.md). Run the ingestion CLI with `python -m src.knowledge_base.cli --source all`; see the current [ingestion report](reports/knowledge-base-ingestion-report.json). PDF support is optional: install `python -m pip install -e .[pdf]` to enable the RAND PDF importer.

## Measured threat-modelling pipeline

Run `make experiment` against the running stack to execute security scenarios,
capture actual evidence, verify its integrity, retrieve imported security references,
apply explicit analyst-authored assessment rules, and produce a report with separate
evaluation inputs and private reference outcomes. No invented seed records are used.
See [pipeline commands and interpretation](simulations/PIPELINE.md) and
[simulation evidence](simulations/README.md). External predictions can be evaluated
with `python -m src.evaluation.cli`; without predictions, no accuracy is claimed.

## Symbolic attack-path planning prototype

The separate [`attackpath/`](attackpath/README.md) prototype models small incident
graphs as symbolic actions, preconditions, effects and controls. Its verifiable
reward and disjoint synthetic data splits support future planning/RLVR experiments.
The committed data and tests validate the symbolic harness; no policy has been
trained, and the results do not establish real infrastructure attack success or
AI-DC Sentinel threat-modelling performance. Follow `attackpath/TRAINING.md` for
its commands and split/data interpretation.
## Model inference pipeline

The model interface in `src/models/` accepts the existing `FacilityManifest` and returns a validated `AnalysisResponse`. The local Hugging Face provider is lazy-loaded, uses one model at a time, defaults to local-only model files, and records token, latency, and available CUDA memory metrics. The offline mock provider is available for pipeline integration without a GPU. This milestone implements inference only; it does not train models, retrieve knowledge-base evidence, or independently verify model claims.

Install the optional Colab/local inference dependencies with `pip install -e ".[model]"`. Select the model ID in `configs/model.yaml`; candidate IDs include `Qwen/Qwen3-8B`, `meta-llama/Llama-3.1-8B-Instruct`, and `fdtn-ai/Foundation-Sec-8B-Instruct`. Qwen is the default. `local_files_only: true` prevents implicit downloads; download/cache model files explicitly first. For gated models, configure Hugging Face access through the environment and accept the model terms. Run `threatmodelIntelligence.ipynb` sequentially in Colab and call `unload_model()` when finished to release the CUDA allocation.
