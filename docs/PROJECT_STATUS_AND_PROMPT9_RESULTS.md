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

### Prompt v4 few-shot smoke result

`FAC-CAMPUS-01`, Llama 3.1 8B Instruct (4-bit), NVIDIA L4: 9,375 prompt tokens, 2,714 generated, 148.4 s. The raw output put `explanation` before `classification` as instructed. All 13 classifications match the predicate rule and the authored seed labels (13/13; TH-001–TH-010 `NOT_APPLICABLE`, TH-011–TH-013 `UNKNOWN`), with no invented IDs, duplicates or other-facility evidence. One semantic issue remains: `MISSING_PREDICATE_EVIDENCE` on TH-010. The model cited the explicitly false precondition `training.external_data_enabled`, which is sufficient for `NOT_APPLICABLE`. It omitted the `UNKNOWN` unsafe_when fact `training.external_data_screened`. The classification is correct, but the evidence list is incomplete under the validator's cite-every-predicate rule. The validator was not relaxed to make this pass.

### Prompt v4 zero-shot smoke result

Same facility, model and prompt version, no demonstrations: 6,731 prompt tokens, 2,584 generated, 139.3 s. The pipeline-level checks pass: 13/13 findings, the expected threat IDs, canonical current-facility evidence references, no duplicates and no other-facility content. The model-level checks do not pass: 23 semantic issues and 7/13 agreement.

| Issue | Count | Threats |
|---|---:|---|
| Classification contradicts predicates | 6 | TH-001, 004, 006, 008, 009 `APPLICABLE`; TH-010 `UNKNOWN` |
| Confidence 1.0 on a contradicted classification | 5 | TH-001, 004, 006, 008, 009 |
| Precondition evidence not cited | 12 | all but TH-001; `model.weights_present` is almost always the omitted fact |

The explanations show why. The model states the verdict first ("…is APPLICABLE because…") and then checks the predicates, so it decides before it reasons. Several explanations call the deciding predicate "explicitly false" and still conclude `APPLICABLE` (TH-001, TH-006, TH-009). Some compare values wrongly (TH-004 treats `jwt_validated` = true as matching required false; TH-008 treats `synthetic_credentials` = false as matching required true). Some cite another threat's fact (TH-004 cites `identity.synthetic_credentials`; TH-008 cites `identity.rsa_signing_bits`). TH-010 ignores its false precondition `training.external_data_enabled`.

The few-shot v4 run on the same prompt reached 13/13 with one evidence omission. The demonstrations supply the explain-then-conclude pattern that zero-shot lacks. That difference is the few-shot vs zero-shot effect the baseline is meant to measure, observed here on a single facility.

**Smoke-gate interpretation:** a smoke test should confirm that the pipeline is correct (parsing, identifiers, evidence-reference format, finding count, no leakage, diagnostics recorded), and both v4 runs do. Predicate consistency of the model's classifications is the outcome being measured, not a gate the model must pass. Tuning prompts until zero-shot also passes on a test facility would fit the baseline to the test set.

### Prompt v4 full held-out results

Run ID suffix `20261206_072258`: all six test facilities, Llama 3.1 8B Instruct (4-bit), greedy decoding, a single run per configuration, no failures. The test labels are imbalanced: 56 `NOT_APPLICABLE`, 18 `UNKNOWN` and **only 4 `APPLICABLE`** (CAMPUS-02 TH-010, CAMPUS-03 TH-003, ENCLAVE-02 TH-009, ENCLAVE-03 TH-007).

| Facility | FS agree | FS issues | ZS agree | ZS issues |
|---|---:|---:|---:|---:|
| CAMPUS-01 *(prompt tuned on it)* | 13/13 | 1 | 7/13 | 23 |
| CAMPUS-02 | 12/13 | 1 | 5/13 | 12 |
| CAMPUS-03 | 12/13 | 2 | 6/13 | 25 |
| ENCLAVE-01 | 13/13 | 1 | 7/13 | 23 |
| ENCLAVE-02 | 12/13 | 2 | 6/13 | 24 |
| ENCLAVE-03 | 13/13 | 1 | 8/13 | 20 |
| **All six** | **75/78 (96.2%)** | 8 | **39/78 (50.0%)** | 127 |
| **Excluding CAMPUS-01** | **62/65 (95.4%)** | 7 | **32/65 (49.2%)** | 104 |

Per class (all 78 test threats; P = precision, R = recall):

| Class (n) | FS P / R / F1 | ZS P / R / F1 | Always `NOT_APPLICABLE` P / R / F1 |
|---|---|---|---|
| APPLICABLE (4) | 1/1 / **1/4** / 0.40 | 1/27 / **1/4** / 0.06 | — / 0/4 / 0.00 |
| NOT_APPLICABLE (56) | 56/59 / 56/56 / 0.97 | 20/22 / 20/56 / 0.51 | 56/78 / 56/56 / 0.84 |
| UNKNOWN (18) | 18/18 / 18/18 / 1.00 | 18/29 / 18/18 / 0.77 | — / 0/18 / 0.00 |
| **Macro-F1** | **0.79** | **0.45** | 0.28 |
| Accuracy | 96.2% | 50.0% | 71.8% |

Error types:
- **FS:** all 3 classification errors are `APPLICABLE` → `NOT_APPLICABLE` (CAMPUS-02 TH-010, CAMPUS-03 TH-003, ENCLAVE-02 TH-009). The other 5 issues are missing predicate evidence.
- **ZS:** `NOT_APPLICABLE` → `APPLICABLE` ×26, `NOT_APPLICABLE` → `UNKNOWN` ×10, `APPLICABLE` → `NOT_APPLICABLE` ×2, `APPLICABLE` → `UNKNOWN` ×1. 28 errors carry confidence ≥ 0.8, and 60 findings omit predicate evidence.

Interpretation:
1. FS outperforms ZS on every facility, by 5–7 threats each, including the five facilities the prompt was not tuned on.
2. **ZS accuracy (50%) is below the always-`NOT_APPLICABLE` baseline (71.8%).** It mostly over-claims threats (26 false `APPLICABLE`, APPLICABLE precision 1/27), often with high confidence.
3. **FS's 96% accuracy hides that it detects only 1 of the 4 real (`APPLICABLE`) threats.** All of its errors are missed threats, the most consequential error type for a security assessment. ZS also detects only 1 of 4.
4. With only 4 `APPLICABLE` cases, recall of 1/4 has a Wilson 95% interval of roughly 5%–70%. The test set cannot estimate threat-detection recall reliably. That is a dataset limitation to fix before drawing conclusions about recall (more `APPLICABLE` cases in held-out data).
5. Report per-class metrics and the trivial baseline alongside accuracy; accuracy alone is misleading on this label distribution.
6. **All four test `APPLICABLE` threats have the same shape: a missing control.** Each has `unsafe_when` requiring `false` with the fact observed `ABSENT` (false), so the predicate *holds* (a double negative). Few-shot recognised only TH-007 (`transport.tls`). The only `APPLICABLE` demonstration (LAB-03 TH-008) shows the opposite shape (required `true`, observed `PRESENT`). No demonstration shows "required false, observed false → holds". Working hypothesis: the model reads an `ABSENT`/false value as an explicitly false predicate. Confirm by reading the three missed explanations before acting on this. Dev has one case of the same shape (CLOUD-03 TH-002). Any fix (for example, choosing demonstrations that cover each required/observed combination) must be validated on dev and reported as a post-hoc change, because the failure was found on test.

   **Confirmed from the explanations.** In all three misses the model writes "`unsafe_when` X requires false; fact … is ABSENT (false), so the predicate is explicitly false". For TH-007 it writes the same comparison correctly ("ABSENT (false), so the predicate holds"). The model judges the predicate from the fact's value instead of comparing it with `required_value`. That shortcut happens to be correct for the 18 test cases of shape "required true / observed ABSENT" (all correctly `NOT_APPLICABLE`). It is wrong for every "required false / observed ABSENT" case, which is exactly the missing-control `APPLICABLE` shape. Because each explanation states its predicate steps before the classification, the error is localised to one inspectable comparison step, and the classification follows faithfully from the stated (wrong) step.

   **Prompt v5 (post-hoc fix, pre-registered before any v5 run).** Three changes, none specific to the test threats:
   - Demonstrations are chosen to cover each `unsafe_when` shape (`example_strategy: shape_coverage`, 4 examples: missing-control APPLICABLE, required-true APPLICABLE, required-false/PRESENT NOT_APPLICABLE, UNKNOWN).
   - Demonstration explanations name both values and the comparison result ("required false, observed ABSENT (false) …; the values match, so the predicate holds").
   - `system_prompt_v5.txt` states that a predicate is judged by comparing two values, never by the observed value alone, and defines the missing-control case.

   v4 is unchanged: its configs pin `prompt_builder_version: v4`, and v4 test prompts were verified byte-identical to the committed v4 code.

   *Validation design.* `--split train` and `--split dev` for both v4 and v5, each using its exact test-time demonstrations. Threats demonstrated from the assessed facility by either version are excluded from scoring for both: LAB-01 TH-004, LAB-02 TH-008/TH-011, LAB-03 TH-006/TH-008. That leaves **73 validation threats: 43 NOT_APPLICABLE, 17 UNKNOWN, 13 APPLICABLE, of which 10 are missing controls** (LAB-01 TH-006/007/009, LAB-02 TH-006/007/009, LAB-03 TH-004/007/009, CLOUD-03 TH-002).

   *Pass criterion, all required:* (1) v5 detects ≥ 8/10 missing controls; (2) v5 has at most 1 more NOT_APPLICABLE error than v4 and (3) at most 1 more UNKNOWN error than v4 on the same 73 threats; (4) v5 has no `UNKNOWN_THREAT_ID` or `INVALID_EVIDENCE_REFERENCE` issues. Run v5 on test once only if all four hold, and report it as a post-hoc change next to the v4 primary result. If it fails, do not iterate on test. The v4 validation run also checks whether the missing-control failure reproduces outside the test set.

   **v5 validation result: FAIL. v5 was not run on test; v4 remains the primary result.**

   | On the 73 validation threats | v4 | v5 |
   |---|---:|---:|
   | Missing controls detected (of 10) | 3 | 4 |
   | APPLICABLE errors (of 13) | 8 | 8 |
   | NOT_APPLICABLE errors (of 43) | 1 | 3 |
   | UNKNOWN errors (of 17) | 0 | 1 |
   | Invented IDs / invalid evidence | 0 | 0 |
   | Criteria 1–4 | — | FAIL, FAIL, pass, pass |

   Findings:
   1. **The missing-control blind spot reproduces outside the test set.** v4 detects 3/10 on validation and 1/4 on test: 4/14 overall. It is not an artifact of the test facilities.
   2. **The prompt-level fix does not work for this model.** v5 adds a demonstration of exactly this shape, value-comparison wording and an explicit rule. It still misses 6/10, and it adds two NOT_APPLICABLE errors and one UNKNOWN error. 4/10 versus 3/10 is within noise.
   3. **Errors cluster by facility, all-or-nothing.** Missing controls by facility: LAB-01 0/3 (v4) and 0/3 (v5); LAB-02 3/3 and 3/3; LAB-03 0/3 and 0/3; CLOUD-03 0/1 and 1/1. That suggests the model settles on one reading of the pattern early in a facility's response and repeats it for the later findings, rather than judging each predicate independently. This is consistent with the carry-over seen in the v2/v3 runs. It is a hypothesis: the explanations have not been read and order effects have not been tested. A one-call-per-threat run (D1 in `steps.md`) would test it directly, and training needs that format anyway.

   Validation data for a fix, without using test: excluding the three demonstration scenarios, the train facilities contain 10 missing-control `APPLICABLE` cases and dev contains 1. The model is not trained, so train facilities that are not used as demonstrations can serve as a validation set for prompt changes.

**Test-set tuning caveat:** prompts v3 and v4 were revised after inspecting outputs for `FAC-CAMPUS-01`, which is a **test-split** facility. Report its results separately from, or with a disclosure alongside, held-out metrics. Make any further prompt changes against dev-split facilities, not test facilities. This is still one-facility agreement with authored seed labels that require expert review, not validated accuracy.

### Foundation-Sec-8B-Instruct comparison (prompt v4, same pipeline)

Same prompts, demonstrations, 4-bit quantisation and greedy decoding as the Llama v4 runs; only the weights differ (`--model-config configs/model_foundation_sec.yaml`). Foundation-Sec shares the Llama 3.1 8B backbone and was instruction-tuned on 4096-token sequences; our prompts are 9–12k tokens, so this is a long-context transfer test, not a like-for-like domain test.

| Temperature 0 | Llama-3.1-8B-Instruct | Foundation-Sec-8B-Instruct |
|---|---:|---:|
| **Few-shot** test accuracy (78 threats) | 75/78 (96.2%) | 69/78 (88.5%) |
| Few-shot test missing controls detected (of 4) | 1 | 0 |
| Few-shot test errors NOT_APPLICABLE / APPLICABLE / UNKNOWN | 0 / 3 / 0 | 5 / 4 / 0 |
| Few-shot validation accuracy (same 75 train/dev threats) | 65/75 (86.7%) | 60/75 (80.0%) |
| Few-shot validation errors NOT_APPLICABLE / APPLICABLE / UNKNOWN | 1 / 9 / 0 | 7 / 8 / 0 |
| Few-shot validation missing controls detected (of 11) | 3 | 3 |
| **Zero-shot** test accuracy (78 threats) | 39/78 (50.0%) | 68/78 (87.2%) |
| Zero-shot test missing controls detected (of 4) | 1 | **4** |
| Zero-shot test errors NOT_APPLICABLE / APPLICABLE / UNKNOWN | 36 / 3 / 0 | 10 / 0 / 0 |
| Zero-shot wrong with confidence ≥ 0.8 | 28 | 10 |
| Invented IDs / invalid evidence (all runs) | 0 | 0 |

The validation rows use the same 75 threats for both models: train and dev facilities, minus the three v4 demonstration threats.

Findings:
1. **With demonstrations, the security-tuned model is worse.** In few-shot, Foundation-Sec trails Llama on test (6 more errors) and on validation (5 more). Most of the gap is NOT_APPLICABLE errors: 5 vs 0 on test, 7 vs 1 on validation.
2. **Without demonstrations, Foundation-Sec finds every missing control, but over-flags.** Zero-shot accuracy is 87.2% against Llama's 50.0%, and it finds all 4 test missing controls. 9 of its 10 errors are NOT_APPLICABLE threats flagged APPLICABLE with confidence 0.9–1.0, so finding precision is 4/13 (0.31) at recall 1.0. All 9 have the same shape: the unsafe condition requires a fact to be **true** and the fact is **ABSENT** (TH-001, TH-005, TH-008). The explanations invert the requirement, for example "requires that synthetic credentials are not used". The test set has 22 threats whose unsafe-condition fact is ABSENT. Foundation-Sec zero-shot flags 13 of them: all 4 where ABSENT is unsafe and 9 of the 18 where ABSENT is safe.
3. **Few-shot demonstrations appear to suppress Foundation-Sec's missing-control detection** (4/4 zero-shot vs 0/4 few-shot on test). A plausible cause is that the v4 demonstrations include no missing-control case, so the model copies the demonstrated reading. This is a hypothesis.
4. **With demonstrations, the missing-control blind spot is not specific to Llama.** Both models detect 3/11 on validation.
5. **Neither model compares the required value with the observed one.** Each appears to react to the observed status alone. Llama few-shot mostly reads ABSENT as safe (1/4 missing controls, no false alarms). Foundation-Sec zero-shot reads ABSENT as unsafe about half the time when it is safe. The errors are consistent with direction-of-comparison heuristics rather than a lack of security knowledge. This motivates predicate-level supervision (SFT on per-predicate comparisons, M5) and a verifiable reward on the classification (M6). It argues against more domain pre-training. This is a pattern seen in test errors, not yet measured over all predicate shapes.
6. **Temperature is not a lever.** On the 75 validation threats, T = 0, 0.1, 0.3 and 0.5 (seed 42) gave identical error counts per class (15 errors; 3/11 missing controls). By the pre-registered rule (fewest errors, ties to the lower temperature), T = 0 was kept, and no seed repeats or extra test runs were made. `local_hf.py` enables sampling for T > 0. The identical results mean the model's per-classification choices are near-deterministic at these settings. Whether the raw text differed between temperatures has not been checked.

Foundation-Sec licence: see the model's NOTICE.md; do not redistribute weights or derived checkpoints without checking it.

### Handoff to the Docker testbed (Person B)

The 8B models need a GPU and do not run inside the 4 GiB Compose stack. The testbed integration therefore replays model outputs. `scripts/export_model_predictions.py` converts `baseline_runner` output directories into the `{"id","label"}` Prediction JSONL scored by `scripts/evaluate_dataset.py`. The mapping is APPLICABLE→finding, NOT_APPLICABLE→mitigated, UNKNOWN→not_assessed. Invented threat IDs and few-shot-demonstrated threats are dropped. Report `finding_precision`/`finding_recall` as the headline.

Results from the testbed scorer on test (78 threats, 4 true findings):

| Run | finding precision | finding recall | label accuracy (ceiling 93.6%) |
|---|---:|---:|---:|
| Llama few-shot v4 | 1.00 (1/1) | 0.25 | 89.7% |
| Llama zero-shot v4 | 0.04 (1/27) | 0.25 | 50.0% |
| Foundation-Sec few-shot v4 | — (no findings) | 0.00 | 88.5% |
| Foundation-Sec zero-shot v4 | 0.31 (4/13) | 1.00 | 82.1% |

No configuration gets both: either findings are missed (few-shot) or there are many false alarms (zero-shot). Foundation-Sec few-shot never predicts APPLICABLE. Its 5 NOT_APPLICABLE errors are therefore UNKNOWN predictions. `label_accuracy` has a ceiling of 93.6% on test (73/78) for a perfect three-class model, because the 5 `not_applicable` labels map to `mitigated`.

### Live analysis service check

`src/serving/analysis_service.py` runs the model on any submitted facility and checks each classification against the threat predicates. The API is submit/poll, because generation takes longer than tunnel timeouts. A live run used Llama-3.1-8B few-shot v4 on a Colab L4. The input was an unseen copy of FAC-CAMPUS-02 with `network.storage_public` changed to PRESENT (true). It took 153 s, and the model disagreed with the verifier on 1 of 13 threats:
- **TH-005 (storage exposed to external clients):** the newly introduced gap. Shape: required true, observed PRESENT. Model and verifier both APPLICABLE.
- **TH-010 (unscreened external training data):** a pre-existing missing control. Shape: required false, observed ABSENT. The model said NOT_APPLICABLE; the verifier says APPLICABLE.

The live run reproduces the offline finding. The model detects a control that is present and unsafe, and misses a control that is absent.

The model's TH-010 explanation shows the error directly: "unsafe_when training.external_data_screened requires false; fact:…:training.external_data_screened is ABSENT (false), so the predicate is explicitly false." The required value and the observed value are both false, so the predicate holds. The model treats the observed value "false" as the predicate's truth value. TH-005 (required true, observed true) is reasoned correctly in the same format.

**Prompt-design caveat:** the v4 explanation template uses "explicitly false" for a predicate that does not hold. The v4 demonstrations only show "ABSENT (false)" next to "explicitly false", because no demonstration has a missing control. The model's wording copies that pairing, so the v4 prompt may reinforce the shortcut. v5 removed the ambiguity ("required …, observed …; the values match") and added a missing-control demonstration, and still detected only 4/10 on validation (v4: 3/10). The wording therefore contributes but does not explain the failure on its own. Foundation-Sec zero-shot, with no demonstrations, errs in the opposite direction.
