# AI-DC Sentinel repository architecture

## Goal and scope

This repository is the research and data foundation for **Adversary-Informed AI Data Centre Threat Modelling**. It supports synthetic facility descriptions, source-grounded threat records, control verification, adversary context, retrieval, evidence checks, and reproducible evaluation. This commit is only the scaffold: there is no model training, inference pipeline, generated dataset, invented taxonomy, or external framework crosswalk.

The supplied project references are in `docs/references/` (plural). They frame the work around public sources such as SL5, RAND, MITRE ATT&CK, MITRE ATLAS and NIST SP 800-53, with synthetic facilities and evidence-backed labels. They also establish the split: Person A owns intelligence, datasets, taxonomy, model/retrieval/reasoning/evidence/evaluation; Person B owns testbed, simulation, telemetry, event processing, APIs and dashboard. The pre-existing `facility.yaml` is intentionally preserved as an empty file for its owner to define.

## Data flow

```text
public source material -> knowledge_base -> source-backed taxonomy + rules
synthetic facility manifest -> typed data records -> threat/applicability work
threat records + evidence references -> verification -> evaluation outputs
```

Each stage should preserve provenance and stable input revisions. LLM output is a candidate finding; evidence references and deterministic checks should remain independently inspectable.

## Repository areas

- `datasets/raw/`: immutable, source-faithful downloads or hand transcriptions; record source, retrieval date, licence, checksum and transformation history in a manifest.
- `datasets/processed/`: normalized derivatives, never the only copy of source material.
- `datasets/manifests/`: dataset release metadata, schema version, source revisions, record counts and checksums.
- `datasets/threats/`, `ground_truth/`, `adversary_profiles/`: JSONL records for threat candidates, reviewed labels and public-source adversary context.
- `datasets/splits/`: versioned train/dev/test membership; prevent facility/scenario leakage across splits.
- `knowledge_base/{sl5,rand,mitre_attack,mitre_atlas,nist}/`: source documents or source-native exports with acquisition metadata. Keep licences and source terms with the materials. No references have been copied into these folders yet.
- `taxonomy/`: source-native threat vectors, control records, adversary techniques and explicit mappings. Entries must include provenance; cross-framework mappings require evidence and review.
- `rules/`: applicability rules with rationale, inputs and source references. Keep deterministic logic separate from model reasoning.
- `src/data/`: Pydantic records, safe YAML/JSONL readers, configuration, seed setup and structured logging.
- `src/taxonomy/`: future parsing, validation and mapping logic for source-backed taxonomies.
- `src/generator/`: Person B integration point for synthetic facility and scenario generation.
- `src/verifier/`: deterministic evidence, applicability and control checks; coordinate interfaces with Person B.
- `src/retrieval/`: Person A integration point for retrieval over the local knowledge base.
- `src/models/`: model-agnostic reasoning interfaces. Training is explicitly out of scope for the scaffold.
- `src/evaluation/`: metrics, adjudication records and reproducibility reports.
- `src/experiments/`: experiment definitions and run orchestration; record config hashes and seeds.
- `configs/`: checked-in non-secret defaults. Keep credentials outside version control.
- `tests/`: pytest checks for schemas, parsers, rules and deterministic behavior as implementations arrive.
- `reports/`: generated evaluation reports; keep source data and run metadata linked.
- `docs/`: architecture, contracts and research decisions. Existing source notes remain in `docs/references/`.

## Dataset versioning

Use immutable releases named `<dataset>-vMAJOR.MINOR.PATCH` (for example, a release name only; no dataset is created here). MAJOR means incompatible schema or label semantics, MINOR adds records without changing existing meaning, PATCH corrects metadata or non-semantic errors. Never silently edit a released dataset: issue a new release and retain the old manifest. A manifest records schema version, source revisions, creation timestamp, record count, split policy, transformation code revision and SHA-256 of each artifact. Raw source snapshots are immutable; processed data points back to raw checksums. Store JSONL as UTF-8, one object per line, with stable source-provided identifiers where available. Do not invent framework identifiers or mappings to fill gaps; represent unknown/unmapped explicitly.

## Ownership boundaries

Person A owns source ingestion, taxonomy, threat and ground-truth dataset curation, retrieval/reasoning, evidence verification policy, and model evaluation. Person B owns the disposable synthetic facility, telemetry/event processing, testbed APIs and dashboard. Shared Pydantic contracts belong in `src/data/`; schema changes should be reviewed by both owners. Physical, personnel and supplier controls in synthetic manifests are simulations and must not be presented as validated facility controls.

## Safety and research integrity

Use public sources and synthetic data. Keep credentials out of the repository; do not execute model-generated commands. Record evidence locations rather than unsupported claims, distinguish unknown from absent, and retain human review for adjudicated labels and any future response workflow. No real facility assurance is implied by this scaffold.
