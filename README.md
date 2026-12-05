# AI Safety Hackathon 2026

## Project

An experimental, isolated AI data centre security testbed for evaluating defensive reasoning and incident response.

## Roadmap

- [ ] Build a minimal Docker-based facility with identity, research and storage services.
- [ ] Define independently verifiable security invariants.
- [ ] Implement reproducible, controlled incident scenarios and telemetry collection.
- [ ] Evaluate AI-assisted diagnosis and approved defensive responses against deterministic checks.
- [ ] Compare baseline and augmented model configurations.
- [ ] Document results, limitations and reproducibility instructions.

## Scope and safety

Use only synthetic data, dummy model artifacts and disposable local environments. No external targets, real credentials or unrestricted agent execution. Physical, personnel and supplier processes are represented as simulations, not validated facility controls.

## Status

Initial project scaffold. Implementation and experimental results are pending.

## AI-DC Sentinel architecture scaffold

This repository is the research foundation for **Adversary-Informed AI Data Centre Threat Modelling**. The architecture, module responsibilities, ownership boundaries, safety limits and dataset versioning rules are documented in [docs/architecture/architecture.md](docs/architecture/architecture.md).

The scaffold provides typed Pydantic records, YAML and JSONL readers, validated configuration, deterministic seed setup, JSON structured logging, and pytest configuration. `src/data/` contains shared primitives; `src/taxonomy/`, `src/generator/`, `src/verifier/`, `src/retrieval/`, `src/models/`, `src/evaluation/` and `src/experiments/` define future module boundaries. Model training is not implemented.

Taxonomy and applicability files start empty on purpose. Populate them only with source-backed entries and provenance; do not invent security-control IDs, threat IDs or framework mappings. Dataset release and provenance conventions are in the architecture document. Supplied source notes are under `docs/references/`.

Install development dependencies with `python -m pip install -e .[dev]`. Run checks with `pytest`.

## Security reference ingestion

Source-specific local importers, formats, source mapping rules, and provenance outputs are described in [knowledge_base/README.md](knowledge_base/README.md). Run the ingestion CLI with `python -m src.knowledge_base.cli --source all`; see the current [ingestion report](reports/knowledge-base-ingestion-report.json). PDF support is optional: install `python -m pip install -e .[pdf]` to enable the RAND PDF importer.
