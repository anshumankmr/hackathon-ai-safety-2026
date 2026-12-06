# AI-DC Sentinel repository architecture

## Goal and current scope

The repository supports **Adversary-Informed AI Data Centre Threat Modelling** with four connected work areas:

1. A disposable Docker testbed for exercising software security boundaries.
2. A provenance-preserving public security knowledge base and small D1–D4 research seed.
3. A deterministic pipeline that turns captured testbed evidence into rule-based assessments and evaluation inputs.
4. A separate symbolic attack-path planning prototype.

The testbed and attack-path prototype are research instruments, not a model of a production data centre. The measured pipeline currently uses explicit analyst rules and lexical retrieval; it does not generate threat assessments with an LLM. No model-training run or independent model accuracy result is claimed. The local ONNX classifier is a synthetic workload for the testbed and is unrelated to threat-modelling model performance.

## Workstreams and data flow

### Knowledge, datasets and measured lab pipeline

```text
public source snapshots -> source-specific importers -> knowledge_base records
authored seeds + curated references -> D1–D4 datasets -> validation/export
Docker scenarios -> captured telemetry -> evidence verifier
evidence + analyst rules -> lexical source retrieval -> assessments and evaluation inputs
independent predictions (optional) -> evaluation metrics
```

`make experiment` runs the testbed scenarios and measured-evidence path. The pipeline checks the captured evidence, applies versioned analyst-authored rules, and produces separate input and reference files. Its reference outcomes are not expert-adjudicated ground truth. Model evaluation is only meaningful when independent predictions are supplied; without them the evaluation status is `not_evaluated`.

### Symbolic planning prototype

```text
symbolic action graphs -> structurally separated train/test JSONL
model-facing graph description -> proposed action sequence -> deterministic reward
```

`attackpath/` is a separate planning experiment. It has its own graph generator, verifier, baselines, and tests. Its synthetic puzzle results do not evaluate the D1–D4 threat-modelling benchmark, and the repository has not trained an RL policy with this harness. See [attackpath/README.md](../../attackpath/README.md) and [attackpath/TRAINING.md](../../attackpath/TRAINING.md).

## Repository areas

- `datasets/d1_facilities.jsonl`, `d2_threats.jsonl`, `d3_ground_truth.jsonl`, and `d4_adversary_intelligence.jsonl`: the current 12/156/156/4 record seed release. D2 contains facility-specific scenario instances over 13 reusable threat templates. `datasets/manifest.json`, JSON Schemas, source registry, reference catalog and generator inputs describe its provenance and validation rules. These are not yet a mature or expert-adjudicated benchmark.
- `datasets/examples/` and generated `reports/datasets/`: example predictions and exported evaluation inputs/answers. The answer split is a workflow boundary, not a security boundary from someone with repository access.
- `knowledge_base/{sl5,rand,mitre_attack,mitre_atlas,nist,threagile}/`: imported source snapshots under `raw/` and normalized `records.jsonl`. `knowledge_base/manifest.json`, `source_mappings.json` and `reports/knowledge-base-ingestion-report.json` record source provenance and import status. Ingestion reads local snapshots; it does not fetch remote updates automatically.
- `src/knowledge_base/`: shared provenance models, source-specific parsers and ingestion CLI.
- `src/data/`: typed data contracts, YAML/JSONL helpers, configuration, deterministic seeding and structured logging.
- `src/generator/`: strict AIDCSB FacilityManifest schema and deterministic synthetic facility generation. The CLI writes JSONL records plus a seed, parameter and statistics sidecar under `datasets/manifests/`.
- `rules/applicability_rules.yaml` and `src/verifier/applicability.py`: typed, deterministic conditions with source-validated control mappings and three-state results. The initial rules cover only evidence fields present in FacilityManifest; uncovered categories remain out of scope until their evidence is modeled.
- `taxonomy/threat_vectors.yaml`, `security_controls.yaml`, and `mappings.yaml`: initial internal categories and source-validated references/control mappings. `taxonomy/adversary_techniques.yaml` remains a separate unpopulated placeholder. Mapping confidence and rationale are analyst judgments, not official cross-framework equivalences.
- `rules/`: applicability and measured-simulation assessment rules. Rules are analyst authored and must not be presented as official framework crosswalks.
- `src/verifier/`: integrity and lifecycle checks on captured simulation evidence.
- `src/retrieval/`: offline lexical BM25-style search with provenance locators; this is not embedding retrieval.
- `src/experiments/`: Docker scenario orchestration and measured-evidence processing.
- `src/evaluation/`: scoring for supplied predictions. It does not score the pipeline against its own generated labels as independent model performance.
- `src/testbed/`, `compose.yaml`, `infra/`, `simulations/`: local services, synthetic workload, scenario execution and telemetry capture.
- `attackpath/`: independent symbolic action-graph planning environment, hard synthetic generator, verifier, reward functions, baselines and disjoint data splits. No trained model artifact is included.
- `tests/`: source-ingestion, dataset, pipeline, service and attack-path checks. Root pytest configuration covers unit and knowledge-base tests; attack-path tests have their own invocation documented in `attackpath/TRAINING.md`. Docker integration checks use `make test`.
- `docs/`: API, trust boundaries, validation evidence, data conventions, operations and research references.

## Dataset versions and provenance

The current research seed is named `fakews-research-seed-1.0.0` (dataset schema 2.0.0). D1 facts encode `PRESENT`, `ABSENT` or `UNKNOWN`; D3 entries link to their facility-specific D2 scenario and expected assets. D4 attribution confidence and publication dates are explicit, with unknown confidence and null publication date where sources do not substantiate those fields. D3 entries are rule-generated authored scenario labels and carry `seed_requires_expert_review`; they are not labels confirmed by an external adjudication process. Cross-framework mappings are analyst interpretations unless a source explicitly defines the relationship.

For future releases, use immutable `<dataset>-vMAJOR.MINOR.PATCH` identifiers. MAJOR changes incompatible schemas or label meanings; MINOR adds records without changing existing meanings; PATCH fixes non-semantic errors. Keep source snapshots immutable, record source versions and licenses, and include checksums for all generated artifacts. Do not invent external identifiers or mappings to fill gaps.

The manifest is generated from current source inputs and dataset artifacts. After changing a tracked input or seed, review the generated diff and run `make datasets-check` before treating the release as validated.

## Ownership and responsibilities

- **Person A:** public-source ingestion, adversary intelligence, dataset and taxonomy curation, retrieval/reasoning research, verification semantics, and model evaluation. Source ingestion, initial taxonomy validation, and data foundations exist; an LLM reasoning implementation and comparative evaluation remain future work.
- **Person B:** Docker testbed, synthetic software infrastructure, telemetry, event processing, APIs and dashboard. The local testbed and measurement path exist. It does not simulate or validate physical security, personnel vetting, real suppliers, host isolation, or a real data-centre facility.
- **Shared:** maintain schemas and data contracts together. Person A owns label semantics; Person B owns testbed behavior and evidence collection. Both should review changes that affect evidence interpretation.

## Security and research integrity

Use public sources and synthetic data. Keep credentials outside version control and do not execute model-generated commands. Preserve source locators and evidence references, distinguish unknown from absent, and keep analyst inference separate from source-native assertions. The local lab uses development settings and is not production infrastructure. No result here establishes real-facility assurance, framework compliance, adversary attribution, or operational attack success.
