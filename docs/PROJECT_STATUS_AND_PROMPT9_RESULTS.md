# AI-DC Sentinel: codebase status and Prompt 9 results

**Snapshot date:** 6 December 2026  
**Purpose:** One-place overview of the current repository implementation and the latest saved Prompt 9 zero-shot (ZS) and few-shot (FS) smoke runs.

## Executive summary

The repository now contains a synthetic AI data-centre threat-modelling research scaffold, a disposable Docker security testbed, a source-aware knowledge-base pipeline, deterministic facility generation and applicability checks, model-independent inference, and a Prompt 9 baseline runner. It also contains a separate symbolic attack-path prototype.

Prompt 9 has run successfully for one held-out facility (`FAC-CAMPUS-01`) with Llama 3.1 8B Instruct on an NVIDIA L4. Both outputs parsed into the response structure and returned 13 findings. They are **smoke-test results, not a completed evaluation**. Under the dataset's declared mapping from authored labels to classifications, each run agrees on only the three `UNKNOWN` findings (3/13); the other ten are classified `APPLICABLE` where the authored seed labels map to `NOT_APPLICABLE`. These labels are explicitly marked as requiring expert review, so this is a diagnostic comparison rather than benchmark accuracy.

## Repository architecture and implemented work

| Area | Main implementation | Current responsibility and status |
|---|---|---|
| Shared data foundation | `src/data/` | Pydantic data contracts, JSONL/YAML I/O, configuration helpers, deterministic seeding and structured logging. |
| Knowledge base | `src/knowledge_base/` | Separate importers for SL5, RAND, MITRE ATT&CK, MITRE ATLAS, NIST SP 800-53 and Threagile; source provenance, external identifiers and ingestion reporting. Importers support local source files where automated access is unavailable. |
| Threat taxonomy | `src/taxonomy/`, `taxonomy/` | Typed taxonomy and source-mapping validation. Internal identifiers remain distinct from external references; mapping confidence/rationale are analyst judgments, not official framework equivalences. |
| Datasets | `datasets/` | FakeWS seed bundle D1–D4: 12 facilities, 156 facility-specific threat scenarios, 156 authored ground-truth assessments and 4 public adversary capability profiles. A separate AIDCSB FacilityManifest generator output is under `datasets/manifests/`. Dataset documentation and schemas define provenance, split and version conventions. |
| Synthetic facility generator | `src/generator/` | Seeded, parameterized generation of synthetic FacilityManifest cases, including secure, weak, incomplete and contradictory/unknown conditions; writes JSONL and statistics. |
| Applicability and evidence | `src/verifier/`, `rules/` | Deterministic, typed rule evaluation with `APPLICABLE`, `NOT_APPLICABLE` and `UNKNOWN`; explanations, evidence references and control references. These are candidate analyst-authored rules, not expert-adjudicated findings. |
| Retrieval | `src/retrieval/` | Offline lexical retrieval over the imported local knowledge base. It is not a production vector database or a complete RAG system. |
| Model inference | `src/models/`, `configs/model.yaml` | Provider abstraction, mock provider, local Hugging Face provider and validated response parsing. Supports inference; **no model training or fine-tuning is implemented here**. |
| Prompt 9 experiments | `src/experiments/`, `configs/experiments/`, `configs/prompts/` | Reproducible zero-shot/few-shot runner, seeded train-only example selection, prompt construction, result/failure JSONL, metadata and diagnostic semantic/seed-label comparison code. Smoke output snapshots below were produced by runs that do not contain the semantic comparison fields, so those checks must be run on a fresh result using the current runner. |
| Scoring | `src/evaluation/`, `scripts/evaluate_dataset.py` | Dataset scoring/export utilities for prediction coverage and finding metrics; no full benchmark result is implied by a one-facility smoke run. |
| Docker testbed | `infra/`, `src/testbed/`, `simulations/` | Disposable synthetic environment with identity, storage, inference gateway, worker, audit/monitoring and research pipeline. This exercises software controls and telemetry; it does not represent a production facility or validate physical/personnel security. |
| Symbolic attack-path prototype | `attackpath/` | Separate graph/action planning scaffold with synthetic data and verifiable reward structure. No trained policy or real-world attack capability is claimed. |
| Docs and checks | `docs/`, `tests/`, `pyproject.toml`, `Makefile` | Architecture, operations, API, validation and dataset documentation; pytest configuration and unit/integration checks. |

### Responsibility boundaries

- **Person A:** security references and provenance, taxonomy/mappings, dataset definitions, generator/rules, retrieval, model-facing prompt/inference/evaluation pipeline. Current inference is a baseline; RAG, adversary-informed reasoning, critic/evidence verification, expert review and training remain future work.
- **Person B:** Docker testbed, synthetic infrastructure, telemetry/event flow, service APIs and dashboard. The implementation is a disposable software lab and should not be described as a physical data-centre simulator.
- **Shared:** data contracts, integration boundary, architecture and reproducible experiments.

### Important research limitations

- D3 labels are generated from authored scenario rules and carry `seed_requires_expert_review`; they are not expert-adjudicated ground truth.
- The dataset is small and deliberately related to one software-testbed vocabulary. Family-based splits reduce direct family leakage but do not establish statistical independence or representativeness.
- External control/technique mappings are provenance-backed analyst interpretations. They do not establish control implementation, certification or adversary targeting.
- Training, SFT, RLVR/GRPO, a production RAG stack and a full evaluation campaign are not complete.

## Prompt 9 smoke-run results

The snapshots are in the workspace's sibling `prompt9/` directory (outside the repository):

- `prompt9/zero_shot_promptfix/metadata.json` and `predictions.jsonl`
- `prompt9/few_shot_promptfix/metadata.json` and `predictions.jsonl`

Both used the same model, prompt hash, seed, facility and generation cap. The run metadata records `max_new_tokens: 4096`; actual generated token counts were below that cap.

| Measure | Zero-shot | Few-shot |
|---|---:|---:|
| Run / experiment ID | `2239011c-dc47-4fc6-ace7-1176c9e22b37` | `fa953f7e-5676-4721-b14d-cac6c990a44e` |
| Model / hardware | Llama 3.1 8B Instruct / NVIDIA L4 | Llama 3.1 8B Instruct / NVIDIA L4 |
| Facility records evaluated | 1 (`FAC-CAMPUS-01`) | 1 (`FAC-CAMPUS-01`) |
| Inference / structured parse | Success / valid | Success / valid |
| Findings returned | 13 | 13 |
| Classification counts | 10 `APPLICABLE`, 3 `UNKNOWN` | 10 `APPLICABLE`, 3 `UNKNOWN` |
| Latency | 104.1 s | 133.6 s |
| Prompt / generated tokens | 7,850 / 1,886 | 17,692 / 2,318 |
| Few-shot examples | 0 | 3, selected with seed 42 |
| Authored-label agreement* | 3/13 (23.1%) | 3/13 (23.1%) |

\* Recomputed from the saved raw findings using the repository's declared `LABEL_MAP`: `finding`/`accepted_lab_risk` → `APPLICABLE`, `mitigated`/`not_applicable` → `NOT_APPLICABLE`, and `not_assessed`/`out_of_scope` → `UNKNOWN`. In the CAMPUS seed labels, the first ten map to `NOT_APPLICABLE` and the last three to `UNKNOWN`. This is agreement with analyst-authored seed labels requiring expert review, **not validated model accuracy**.

### Output-quality observations

- **Both runs:** generated 13 findings and parsed successfully, but both predicted ten applicable findings against ten authored labels that map to not applicable. Parsing success therefore must not be treated as semantic correctness.
- **Zero-shot:** uses the reusable `TH-001`…`TH-013` threat-template IDs, but its raw evidence references are short fact names such as `model.weights_present` rather than the facility-qualified `fact:FAC-CAMPUS-01:...` form required for auditable references. It assigns confidence `1.0` to its ten applicable findings.
- **Few-shot:** uses facility scenario IDs such as `SC-FAC-CAMPUS-01-TH-001` in the output `threat_id` field, rather than the reusable threat-template IDs (`TH-001`…`TH-013`). Its evidence references are facility-qualified. It selects three training examples (`GT-FAC-LAB-02-TH-011`, `GT-FAC-LAB-03-TH-008`, `GT-FAC-LAB-01-TH-004`) and returns confidence `0.8` for applicable findings, with uncertainty notes that should be reconciled against the classification.
- Both raw responses contain useful explanations and recommendations, but the displayed evidence/classification inconsistencies need semantic validation. These smoke snapshots have `structured_output_valid: true` but **do not contain** `semantic_validation` or `seed_label_comparison` fields. The current runner computes those diagnostics on new runs; it does not retroactively annotate these saved records.

### Decision and next steps

1. Do not treat either smoke run as a result for the study or begin a full comparison from these files.
2. Correct output semantics and field conventions: require exactly one finding per supplied scenario; use the expected threat identifier consistently; require canonical facility-qualified evidence references; and ensure unknown/absent/present facts are distinguished before classifying.
3. Re-run one-facility FS and ZS smoke tests into **new output directories** with the current runner so semantic diagnostics and authored-label comparison are recorded. Review every reported issue and the raw model output.
4. Only after both smoke outputs pass identifier, evidence-reference, missing/duplicate-finding and predicate-consistency review, run the complete held-out set. Keep the authored-label caveat in all reports.

These result files show that the notebook/runtime path can load the model, generate responses and write artifacts. They do not show training, model improvement, expert validation or research-grade performance.

## Prompt v3 (after the semantic-validation few-shot rerun)

A rerun with semantic diagnostics returned `review_required` with 11 issues: 9 predicate/classification mismatches, plus an invented `TH-014` finding citing `FAC-LAB-03` evidence copied from a few-shot example. All 156 authored labels equal the deterministic predicate rule, so the mismatches and the 4/13 label agreement are the same failure. Causes: facts were far from the predicates in a ~17.7k-token prompt (60% of it few-shot examples carrying full training manifests); `applicable_preconditions` and `security_impact` cued APPLICABLE; and the examples were embedded in the same request and used seed-label prose instead of predicate reasoning.

Prompt v3 (`configs/prompts/system_prompt_v3.txt`, `PROMPT_BUILDER_VERSION = "v3"`) applies to **both** zero-shot and few-shot:

- each threat lists its predicates with `required_value` and the current facility's `current_status`, `current_value` and `evidence_ref` (the predicates are not pre-evaluated);
- `applicable_preconditions`, `security_impact`, provenance fields and the duplicate manifest `facts` are removed;
- few-shot demonstrations are separate user/assistant turns containing only their threat's facts and assets, with explanations that walk through the predicate check;
- the request states `expected_threat_ids` and `expected_finding_count`.

Caveat: because the predicate state is supplied next to each threat and labels are rule-determined, v3 measures rule application from supplied facts rather than open-ended threat reasoning. v2 results are not comparable with v3 results.

### Prompt v3 few-shot smoke result and Prompt v4

The v3 few-shot run on `FAC-CAMPUS-01` (9,150 prompt tokens, 2,972 generated, 159.7 s) removed the leakage: 13/13 findings, no invented threat IDs and no training-facility evidence. It still returned `review_required` with 13 issues: TH-001–TH-009 `APPLICABLE` (predicates say `NOT_APPLICABLE`); TH-010 `UNKNOWN` (predicates say `NOT_APPLICABLE` because `training.external_data_enabled` is false); and missing precondition evidence for TH-010, TH-012 and TH-013. Seed-label agreement was 3/13. Two causes are visible in the output. First, the model writes `classification` before `explanation`, so it decides before reasoning and then repeats the pattern. Second, its explanations copy the demonstrations' opening ("precondition model.weights_present…") even for TH-012/TH-013, whose preconditions are other facts.

Prompt v4 (`system_prompt_v4.txt`, builder `v4`) orders each finding `threat_id`, `explanation`, `classification`, …, both in the instructions and in the demonstrations. It requires each explanation to be built from that threat's own predicates before the classification is stated.
