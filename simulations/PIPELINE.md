# Evidence-first threat modelling and evaluation

`make experiment` runs the complete local deterministic pipeline:

1. Execute the real Docker integration scenarios and capture sanitized telemetry.
2. Verify evidence checksums, unique scenarios and complete execution lifecycles.
3. Read the measured facility topology and collect scenario-specific observations.
4. Resolve explicit NIST references against the merged knowledge base. Apply
   `rules/simulation_controls.yaml`, retaining analyst rationale and recommendations.
5. Retrieve relevant source records with an offline BM25 lexical baseline. Attach
   native identifiers, versions, source URLs, record hashes and exact JSONL locators.
   Retrieve public adversary/campaign/case-study context separately; relevance is
   not attribution or a proven relationship between an actor and a technique.
6. Export evidence-bearing evaluation inputs, private reference outcomes and
   traceable control/threat assessments. Record code, source, rules and evidence hashes.
7. Evaluate separately supplied predictions, when available, and retain missing
   predictions in the accuracy denominator.

Prerequisites: healthy local stack (`make up`), `.venv` with `.[test,pdf]`, and
imported source records (`python -m src.knowledge_base.cli --source all`). The
knowledge-base CLI operates on existing local source snapshots. No external model
account, model training or API key is required for this deterministic baseline.

To process an existing run without changing the lab:

```sh
.venv/bin/python -m src.experiments.pipeline \
  --run reports/simulations/RUN_ID \
  --output reports/experiments/NEW_OUTPUT_ID
```

Outputs include `facility.json`, `evaluation_inputs.jsonl`, `manifest.json`,
`evaluation.json`, and `checksums.json`. Answers, detailed assessments and the
readable report are under `private/`. Output directories cannot be overwritten.

Labels have deliberately narrow meanings:

| Label | Interpretation |
|---|---|
| `control_observed` | Mapped scenario assertions passed for this exercised behavior |
| `known_limitation` | Assertions confirmed a documented weakness or limitation, currently delayed JWT revocation |
| `investigation_required` | At least one setup, execution or cleanup assertion failed; inspect evidence before attributing the cause |
| `not_assessed` | No mapping or skipped/incomplete execution; no assurance inferred |

Framework mappings are analyst-authored interpretations, not mappings published
by NIST or proof that a whole control is satisfied. All exact reference IDs must
exist in imported records. Lexical matches from SL5, RAND, ATT&CK, ATLAS and Threagile
remain retrieval candidates; no unsupported crosswalk is invented.

To evaluate an external model or analyst, supply JSONL records containing exactly
`scenario_id` (copied from evaluation inputs) and `label` (one of the labels above):

```sh
.venv/bin/python -m src.evaluation.cli \
  --reference reports/experiments/RUN_ID/private/reference_outcomes.jsonl \
  --predictions /path/to/predictions.jsonl \
  --output reports/evaluation-unique.json
```

Duplicate/unknown IDs and invalid labels are rejected. Reports include coverage,
accuracy and a confusion matrix. Without separate predictions, evaluation reports
`not_evaluated`. Do not score the pipeline against labels it generated and present
that as independent model performance. References derive from executed assertions
plus reviewable rules; they are not expert-adjudicated threat ground truth.

All current cases belong to one measured facility. No random train/test split is
created: repeats of the same scenarios would leak shared implementation assumptions.
Broader claims require separately designed facility families and expert review.
Local file permissions separate answers for workflow purposes only; the same host
user can read them. Evidence hashes detect accidental alteration, not malicious
rewriting by the host owner. Physical, personnel, host-compromise and post-quantum
security are outside this executed suite.
