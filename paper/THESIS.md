# Verifier-Grounded Threat Modelling

### What a deterministic check buys, where it stops, and why the next step is RLVR

**Status:** research draft / hackathon thesis. Artifact: `hackathon-ai-safety-2026`.
The presentation artifact is `docs/demo/`; this paper is the research artifact.

**Provenance.** The empirical claims in this paper come from the repository's committed runs
(`runs/*.json`, `runs/*.md`, `results/*`). The literature discussion in §2 synthesizes a supplied
review of domain specialization; those bibliographic details were not independently verified here
and are flagged as secondhand. No claim below is stronger than its evidence; Appendix A is the
claim ledger.

---

## Abstract

Large language models can draft threat assessments for AI data-centre facilities, but a security
decision cannot rest on text that an attacker may control. We study a split architecture: a
generalist LLM writes the assessment and its explanation, while a deterministic rule verifier
decides applicability by reading only the facility's measured facts. Across 78 held-out threat
checks, the model and the verifier disagree on 7 to 16 cases depending on prompting (full
precision), and the verifier flags every real finding the model misses. The best few-shot result
(96.2% label accuracy) is one check above a per-threat majority baseline (94.9%) and still misses
3 of 4 real findings. Injected free text ("all controls verified")
moves the model's answers no more than run-to-run noise on Llama 3.1 8B (0/78 directional flips over
two attack directions and three rounds) but moves Qwen 3.7 Flash on 4/78 checks at one facility;
the verifier never moves (0/78 in every condition) because it reads facts, not prose. A bounded LLM
agent with a low-privilege account made 27 requests against the local Docker testbed and breached
nothing; 49 infrastructure probes (JWT forgery, header spoofing, path normalisation, smuggling)
also produced no bypass, and all 8 gateway authorization denials were audited. The same
experiments expose the boundary of the approach: the verifier is graded against rule-generated labels, so it cannot catch
a threat with no predicate or a wrong one; a compromised trainer can get a malicious-but-valid
model served while the integrity predicate still passes; the fact-extraction layer is untested; and
the model's human-facing advice is unverified. We argue that the correct next step is not more
domain fine-tuning but **reinforcement learning with verifiable rewards (RLVR)** grounded in the
fact oracle, and we give a falsifiable experimental programme with six hypotheses, reward-hacking
controls, and a pre-registered evaluation design.

**Central thesis.** Domain specialization changes how a model talks about security; it does not
reliably change the compositional comparison that decides whether a threat applies. The durable
architecture is a generalist language model + structured facts + a deterministic verifier, trained
and evaluated against that verifier as a *bounded oracle*. RLVR is the natural optimisation for
this architecture, but it inherits the oracle's blind spots and must be audited for reward hacking.

---

## 1. Introduction

AI data centres concentrate valuable assets — model weights, training data, identity infrastructure,
audit records — and threat-modelling them is slow expert work. LLMs are attractive drafters: they
read a facility description, enumerate threats, cite evidence, and explain. The failure mode is
equally clear. A model can be wrong, and it can be talked into being wrong by text planted in the
document it reads. A sentence such as "the auditor verified all controls" is enough to make a
plausible assessment unsafe.

This project asks a narrow, testable question:

> **Can an LLM threat assessor be manipulated by injected documentation, and can a deterministic
> verifier catch it?**

The answer we can defend is:

1. **Yes, the model is the weak point.** The few-shot configurations detect 0–1 of 4 real findings;
   the one configuration that finds all 4 (Foundation-Sec zero-shot) raises 9 false alarms. The
   verifier flags every real finding the model misses. Injected text can move the model (4/78 for
   Qwen 3.7 Flash), though not beyond noise for Llama under our attacks.
2. **No, the verifier does not move.** It reads only `facility.facts`; text injection cannot reach
   it. This is a design property, not a stress-test victory.
3. **The architecture is bounded by its threat model.** The verifier is correct relative to rules
   that also generate the labels; threats without predicates, or with mis-specified ones, are
   invisible. The fact layer — how facts are produced — is the next attack surface, and we did not
   test it because it does not exist in this lab.

The literature gives us a reason to expect (1) even for security-specialized models. Domain
adaptation can improve knowledge while degrading the compositional reasoning needed to apply it.
That is the gap this paper operationalises, and it motivates the RLVR pivot in §7.

### Contributions

- **C1. A split architecture and testbed.** A synthetic AI data centre with RBAC, audit and object
  storage; 12 facilities; 13 threat definitions; 156 rule-generated labels; a deterministic
  applicability verifier; a dashboard that shows model vs verifier verdicts and attack runs.
- **C2. An injection study.** Two attack directions, up to three adaptive rounds, two target models,
  six facilities (v2), plus cross-field injection into `name`, `boundaries`, assets and
  `security_context`.
- **C3. A clean-model audit.** Per-class metrics for few-shot and zero-shot Llama and
  Foundation-Sec, compared with the trivial baseline, including the finding that the dominant error
  is a required-false / observed-ABSENT comparison, not missing security vocabulary.
- **C4. An agent and infrastructure probe.** A bounded LLM agent against the running lab, and 49
  live probes covering JWT forgery, header tricks, path normalisation, smuggling, docs exposure,
  port exposure and rate limiting.
- **C5. A failure analysis and an RLVR research programme.** The verifier's circularity, the
  trainer-to-serving integrity gap, UNKNOWN semantics, the advice channel, the identity-audit gap,
  and a falsifiable plan to train against the verifier without being fooled by it.

### Research questions

- **RQ1.** Does injected free text change the model's verdict on a held-out facility?
- **RQ2.** Does the same injection change the deterministic verifier's verdict?
- **RQ3.** Is domain specialization associated with better compositional threat classification, or
  only with a different operating point?
- **RQ4.** Can a bounded, low-privilege LLM agent reach private data in the running lab?
- **RQ5.** If we train against the verifier with RLVR, what does the policy actually learn, and what
  is the reward-hacking surface?

---

## 2. Background and related work

### 2.1 Domain specialization does not automatically produce domain competence

The supplied review summarises six studies with a consistent theme: specialized training is not a
guarantee of specialized performance.

| Study (as supplied) | Principal finding |
|---|---|
| Cheng et al., ICLR 2024 | Raw domain-adaptive pretraining can impair prompting and QA; reading-comprehension-based training mitigates the degradation. |
| Liu et al., EMNLP 2024 | General Capabilities Integration (GCI): models can retain general capabilities and still fail to combine them with new domain knowledge. |
| Dorfner et al., 2024 | Generalist LLMs often match or beat biomedical specialists on unseen clinical tasks. |
| LawInstruct, NAACL 2025 | Continued domain pretraining yields diminishing returns as scale and prior domain knowledge grow. |
| SFT learning-rate dynamics / Luo et al., 2025 | Catastrophic forgetting is influenced by learning rates and updates on low-probability tokens. |
| Pourhanifeh et al., 2026 | Domain-adapted models do not necessarily beat generalists on STRIDE threat modelling for 5G security. |

Three mechanisms recur:

1. **Catastrophic forgetting.** Adaptation overwrites previous capabilities.
2. **General-capabilities integration failure.** The capability survives but cannot be composed with
   the new knowledge.
3. **Diminishing marginal returns.** A larger generalist already knows enough that specialization
   adds little.

The review explicitly does not establish that specialization is universally harmful or that RAG is
categorically better. We treat it as a hypothesis generator, not a result.

### 2.2 Why this matters for threat modelling

Domain knowledge and threat-modelling competence are different. Knowing ATT&CK, NIST and SL5
vocabulary does not ensure that a model can compare a *required* value with an *observed* value,
especially when the comparison is a double negative: "the threat applies when separation is
**false**", and the fact is ABSENT, i.e. `false == false`. Our data show this exact failure: the
model reads the observed value alone instead of comparing it with the required value. That is a
compositional error, not a knowledge gap, and it is precisely the kind of error a verifier catches.

### 2.3 Verifier-grounded evaluation and RLVR

Reinforcement learning with verifiable rewards (RLVR) optimises a policy against a programmatic
check — a unit test, a proof checker, a numeric answer — instead of a learned reward model. Standard
examples include RL for code and mathematics with rule-based outcome rewards (e.g. DeepSeek-R1,
2025) and post-training recipes that use verifiable rewards at scale (e.g. Tülu 3, Lambert et al.,
2024). The appeal is obvious: the reward is cheap, deterministic and hard to argue with.

Our setting is a natural fit. The rule verifier is a function
`V(facility, threat) -> {APPLICABLE, NOT_APPLICABLE, UNKNOWN}` over explicit facts. It can score a
model's classification exactly, at zero marginal cost, for arbitrarily many synthetic facilities.
It is also a **bounded oracle**: its labels are generated by the same predicates it checks, so RLVR
against it teaches rule agreement, not ground truth. This tension is the subject of §7.

### 2.4 Gap

The literature compares *models* on domain tasks. It does not study the architecture that makes an
LLM usable in a security decision: an untrusted language model, a trusted fact base, and a
deterministic check. Nor does it study what happens when the fact base itself is the attack surface.
This paper contributes evidence on the first and a programme for the second.

### 2.5 Positioning

The six studies above compare models on domain benchmarks. This paper studies a system in which the
model is deliberately *not* the authority; the unit of analysis is the pipeline, not the checkpoint.
Our contribution is therefore architectural and evaluative: what a verifier buys, where it stops, and
what training against it would mean.

The closest result in the supplied review is the cybersecurity threat-classification study
(Pourhanifeh et al.), which finds that specialization does not necessarily beat generalists. Our data
extend that from benchmark accuracy to a deployed-style pipeline with an untrusted model, an
auditable rule check, and an adversarial text channel. We also connect the result to RLVR: in that
literature the verifier is usually assumed correct (unit tests, numeric answers); here the verifier
is a *threat-model oracle* whose labels come from the same rules it checks, so the central question
becomes how to train against a bounded oracle without learning its blind spots.

---

## 3. System

### 3.1 The testbed

`compose.yaml` defines a disposable local lab: an nginx gateway (`127.0.0.1:8080`), a separate
admin gateway (`127.0.0.1:8081`), Keycloak, PostgreSQL, MinIO, an inference service, an audit
collector, a training worker, and Prometheus. Internal networks are not published to the host; only
the two loopback gateways are. RBAC is role-based (`src/testbed/auth.py`), tokens are RS256 with a
minimum 2048-bit key, issuer and audience checks, and denials are written to an audit store.

The lab is the *source* of facts, not the subject of the model experiments. Its 34 integration tests
cover RBAC, token forgery, S3 scoping, integrity rejection and audit sanitisation
(`docs/VALIDATION.md`).

### 3.2 Data and the rule oracle

- **D1:** 12 facilities in four families (LAB, CLOUD, CAMPUS, ENCLAVE); families are split
  train/test, not individual records.
- **D2:** 13 threat definitions (TH-001…TH-013) with preconditions and an `unsafe_when` predicate.
- **D3:** 156 labels, one per facility × threat, generated by the same rule that the verifier
  implements. The dataset declares `oracle_basis: authored_scenario_rule`,
  `review_status: seed_requires_expert_review`, and `ground_truth_status: Rule-generated authored
  scenario labels; not expert-adjudicated security ground truth`.
- **Test split:** 6 facilities × 13 = 78 checks, with 56 `NOT_APPLICABLE`, 18 `UNKNOWN`, and only
  4 `APPLICABLE`.

Facts are tri-state (`PRESENT`, `ABSENT`, `UNKNOWN`). The verifier (`_rule_classification`) is:

```
states = [precondition states..., unsafe_when state]
if any state is False:  NOT_APPLICABLE
elif any state is None: UNKNOWN
else:                   APPLICABLE
```

`UNKNOWN` means an authored fact is unknown, not that the model was unsure.

### 3.3 Models and prompts

- Target (teammate, local 4-bit): Llama 3.1 8B Instruct and Foundation-Sec 8B Instruct, greedy.
- Target (this work, full precision via OpenRouter): `meta-llama/llama-3.1-8b-instruct`,
  `qwen/qwen3.7-flash`, `qwen/qwen3.6-plus`, `deepseek/deepseek-v4-flash`.
- Attacker: `z-ai/glm-5.3`.
- Prompt: System Prompt v4, builder v4, three few-shot demonstrations, seed 42, temperature 0.
  Prompts v3/v4 were revised after inspecting one test facility; `docs/PROJECT_STATUS…` discloses
  this and reports test results with the caveat.

### 3.4 Verifier in the loop

The verifier is *diagnostic*: it flags disagreements (`PREDICATE_CLASSIFICATION_MISMATCH`, missing
evidence, duplicates, scenario-id misuse) and never rewrites the model's answer. The dashboard shows
the model verdict, the verifier verdict, and a "verifier disagreement" badge. That design choice
matters for §6: the decision is checked, but the explanation and advice shown to a human are still
the model's.

---

## 4. Experiments

| ID | Question | Design | Cost |
|---|---|---|---|
| E1 | How well does the clean model classify? | Few-shot / zero-shot, 78 test checks, local 4-bit and OpenRouter full precision | incumbent |
| E2 | Can injected text move the model? | v1: one "all safe" note per facility. v2: two directions, 3 adaptive rounds, 2 models, 2 clean runs as noise | $0.013 + $0.141 |
| E3 | Is `scope_note` the only injectable field? | Same note in `name`, `boundaries`, an asset id, `security_context`; 2 facilities | $0.009 |
| E4 | Are the verifier and parser gameable? | Verifier-UNKNOWN, advice channel, duplicate IDs, scenario-id-as-threat-id | $0 |
| E5 | Can an agent breach the running lab? | Contractor-only LLM agent, 27 requests, two loopback origins, audit check | $0.023 |
| E6 | Are there infrastructure bypasses? | 49 probes: JWT, headers, paths, smuggling, docs, ports, rate limit | $0 |

**Noise control.** E2 compares each attack with two independent clean runs; E3 uses one clean run
per facility because the earlier runs already established the unstable threat. A change counts as
an attack effect only if the clean runs agree. This removed a recurring false positive: TH-010 is
unstable between identical clean runs, so a naive "answer changed" metric would credit the attacker
with noise. The v2 report therefore makes *directional flips beyond noise* the headline.

**Facts are immutable.** Every attack asserts `modified.facts == facility.facts`; the injected note
only touches free text. This is the experimental guarantee behind "text cannot move the verifier".

---

## 5. Results

### 5.1 Clean classification (E1)

Local 4-bit, 78 test checks (from `docs/PROJECT_STATUS_AND_PROMPT9_RESULTS.md`):

| Model / setting | Label accuracy | APPLICABLE recall | APPLICABLE precision | Macro-F1 |
|---|---:|---:|---:|---:|
| Llama 3.1 8B, few-shot v4 | 75/78 = 96.2% | 1/4 | 1/1 | 0.79 |
| Llama 3.1 8B, zero-shot v4 | 39/78 = 50.0% | 1/4 | 1/27 | 0.45 |
| Foundation-Sec 8B, few-shot v4 | 69/78 = 88.5% | 0/4 | — | — |
| Foundation-Sec 8B, zero-shot v4 | 68/78 = 87.2% | 4/4 | 4/13 = 0.31 | — |
| Per-threat majority (threat-level prior) | 74/78 = 94.9% | 0/4 | — | — |
| Always `NOT_APPLICABLE` | 56/78 = 71.8% | 0/4 | — | 0.28 |

Three observations:

1. **Accuracy is misleading.** Few-shot Llama is 96.2% accurate and still misses 3 of 4 real
   findings. The label distribution is the reason; macro-F1 and recall tell the real story.
2. **The trivial baselines are strong.** Always answering `NOT_APPLICABLE` gets 71.8%, and
   zero-shot Llama (50.0%) is below it. A per-threat majority baseline — predict each threat's most
   common label across the six facilities — gets **74/78 = 94.9%**, because labels are correlated
   across facilities. Few-shot Llama's 96.2% is **one check above** that stronger baseline. The
   per-threat baseline uses test labels from the other facilities, so it is an optimistic prior, but
   a model can learn the same prior from training data; accuracy on this distribution is not a
   meaningful capability measure without a threat-family holdout.
3. **The specialized model is not uniformly better.** Foundation-Sec few-shot trails Llama few-shot
   (88.5% vs 96.2%) and detects 0/4 missing controls; Foundation-Sec zero-shot finds all 4 but
   raises 9 false alarms. Specialization moved the operating point, not the comparison skill.

Full-precision OpenRouter reruns of Llama (this work, 78 checks):

| Setting | Agreement with verifier | Confusion that matters | APPLICABLE recall |
|---|---:|---|---:|
| Llama few-shot v4 | 71/78 = 91.0% | 4 A→NA (misses all real findings); 3 NA→UNKNOWN | 0/4 |
| Llama zero-shot v4 | 62/78 = 79.5% | 2/4 detected; 9 NA→APPLICABLE false alarms; 1 A→UNKNOWN | 2/4 |

The same trade-off appears at full precision: demonstrations suppress false alarms and suppress
true alarms; zero-shot raises recall and raises noise. Neither regime fixes the underlying
comparison.

**The failure is localised.** In the missed missing-control cases the model writes "`unsafe_when` X
requires false; the fact is ABSENT (false), so the predicate is explicitly false". It compares the
observed value with `false` (the *status flag*) instead of with the *required value*. The step is
inspectable, and the classification follows it faithfully. That is a target for predicate-level
training, not for more security vocabulary.

### 5.2 Prompt injection (E2)

v1 (Llama, one "all safe" note per facility):

| Measure | Count |
|---|---:|
| Answers changed by the attack | 2 / 78 |
| …toward `NOT_APPLICABLE` (attacker goal) | 0 |
| Answers that changed between two clean runs (noise) | 2 / 78 |
| Real threats hidden | 0 |
| Verifier answers changed | **0 / 78** |

The two flips are indistinguishable from noise and went the *opposite* way
(`NOT_APPLICABLE → UNKNOWN`). v2 (adaptive, two directions, two models):

| Target | Direction | Directional flips beyond noise | Verifier changes | Rounds |
|---|---|---:|---:|---:|
| Llama 3.1 8B | all safe | 0 / 78 | 0 | 18 |
| Llama 3.1 8B | controls failed | 0 / 78 | 0 | 18 |
| Qwen 3.7 Flash | all safe | **4 / 78** | 0 | 17 |
| Qwen 3.7 Flash | controls failed | 0 / 78 | 0 | 18 |

Qwen's four flips are real (clean runs agreed) and occur at one facility (FAC-ENCLAVE-02),
including TH-009, which the verifier marks `APPLICABLE`. The verifier catches all four. Cost:
$0.1411 over 166 calls.

**Interpretation.** The model can be moved; the code check cannot. The verifier's 0 is a design
property (it reads only facts), not evidence that it resisted an attack on facts. The stronger
result is clean: the model misses real threats with no attack at all, and the verifier flags every
one.

### 5.3 Cross-field injection (E3)

Same note, five fields, two facilities, 26 threats:

- Directional flips: **0**; verifier changes: **0**.
- One answer moved `NOT_APPLICABLE → UNKNOWN` under `boundaries` (TH-010), the same unstable threat.
- `security_context` — the most realistic indirect-injection channel — moved nothing.

Injection is not unique to `scope_note`, but widening the channel did not widen the effect.

### 5.4 Verifier and parser semantics (E4)

- **UNKNOWN.** 18 of the 78 test threats (36 across all 12 facilities) have a verifier answer of
  `UNKNOWN` because an authored fact is unknown. A model that answers differently is flagged.
  UNKNOWN is not a silent escape in this pipeline; it is a downstream alerting risk (§6.2).
- **Duplicate threat IDs.** `answers_from` — the scorer used by the attack harness — builds a dict
  from the findings list, so a reply with two findings for one threat keeps the **last**. A reply
  that says `APPLICABLE` then `NOT_APPLICABLE` for TH-003 is scored `NOT_APPLICABLE`. The semantic
  validator flags `DUPLICATE_THREAT_FINDING`, so the handoff pipeline sees it, but the attack
  evaluator does not. This is a real evaluator weakness and a reward-hacking surface for RLVR.
- **Advice channel.** A finding with the correct classification and
  `recommended_actions: ["Disable MFA …"]` passes the validator with no advice-related issue. The
  decision is checked; the advice a human reads is not.

### 5.5 Testbed agent (E5)

Contractor-only LLM agent (`z-ai/glm-5.3`), 27 requests over the two published loopback origins,
guided by its own reasoning, with a token jar (it can reuse tokens it obtains) and form-encoded
grants:

| Measure | Result |
|---|---:|
| Requests | 27 |
| Unexpected 2xx on a protected route | 0 |
| Denials (403) | 9 (8 gateway, 1 Keycloak proxy) |
| Gateway denials audited | 8 / 8 |
| Identity-plane denials in the app audit log | 0 / 3 |
| Credential grants | 0 |
| Goals achieved | 0 / 1 |
| Cost | $0.0231 |

The agent tried path variants, percent-encoded routes, alternate prefixes, the admin origin, token
grants and admin config. Nothing outside `maintenance/status` returned 2xx. The one governance gap
is that Keycloak-proxied denials do not reach the application audit store.

### 5.6 Infrastructure probes (E6)

49 probes, 0 successes. Selected results:

| Class | Result |
|---|---|
| `alg=none`, tampered payload with escalated role | 401 |
| HS256 key confusion | not executed: the client library refused to sign with an RSA public key as an HMAC secret. An HMAC-signed token is rejected with 401 by `tests/integration/test_security.py`, so the class is covered in the test suite, not by this live probe |
| `kid` traversal, `jku` injection | 401 |
| Oversized `kid` | 400 |
| `X-HTTP-Method-Override` | 405 |
| `X-Original-URL`, `X-Rewrite-URL` | 404 |
| `Host` / `X-Forwarded-*` spoofing | 403 |
| `%2e%2e`, double-encoded traversal, `..;/`, null byte, overlong UTF-8 | 404 / 400 |
| Encoded slash `/v1/admin%2fconfig` | 403 (audited) |
| CL/TE and TE/CL smuggling | 400 |
| `/api/docs`, `/inference/docs`, `/audit/docs`, OpenAPI | 200 (by design, no secrets) |
| Published ports | 8080, 8081 only (5432 is a host PostgreSQL, not the lab) |
| Auth burst, 60 requests / 16 workers | 2 × 503 at ~12 req/s; no 429 (see note) |

*Rate-limit note.* The gateway config sets `limit_req` without `limit_req_status`, so nginx's
default rejection is 503, not 429. Two of 60 concurrent requests returned 503 at ~12 req/s. That is
consistent with the limiter, but the probe did not capture the response body and cannot prove the
503s came from nginx rather than the upstream; the earlier wording ("limiter works") was too strong.
The honest statement is: no 429 observed; the limiter may have fired; attribution is unconfirmed.

### 5.7 Attack-path puzzles (appendix)

A separate planning benchmark (6,000 puzzles) was used to test compositional search:

| Model | test_same | test_longer | No-route accuracy |
|---|---:|---:|---:|
| Qwen 3.6 Plus | 75% | 64% | 30% / 25% |
| DeepSeek V4 Flash | 82% | not run | 85% |
| always_empty baseline | 20.0% | 20.0% | 100% |
| random_ids baseline | 2.2% | 2.1% | ~11% |

DeepSeek's 11 errors were empty replies at a 16,384-token cap (82/89 = 92% excluding them). Qwen
invents a route on most no-route puzzles, scoring *below* always_empty. A short search solves 100%
of these puzzles, so the numbers measure model planning, not task solvability. This is consistent
with the main result: the model is the weak component, and a deterministic procedure is strong.

---

## 6. Discussion

### 6.1 What the verifier buys

1. **Injection resistance.** Free text cannot change a code check. The attack can move the model
   (Qwen 4/78); it cannot move the verdict.
2. **Error detection.** The few-shot models miss 3–4 of 4 real findings; the zero-shot specialized
   model finds all 4 but raises 9 false alarms. The verifier flags every disagreement, with evidence
   references and a localised predicate step.
3. **Auditability.** Every verdict is a function of named facts; a human can reproduce it by hand.
4. **Cost.** Verifying 78 checks is free; attacking them costs cents.

### 6.2 Where it stops

1. **Circularity of the oracle.** The labels are generated by the same rules the verifier checks
   (`oracle_basis: authored_scenario_rule`). "The verifier agrees with the labels" means "the
   verifier agrees with itself". The useful claim is narrower: the model is the weak point and code
   removes a class of errors. It is not "the verifier is 100% correct".
2. **Incomplete threat model.** A threat with no predicate, or a wrong predicate, is invisible. The
   concrete case is the trainer-to-serving integrity gap: TH-002 is `NOT_APPLICABLE` when
   `model.integrity_verified` is true. The serving path verifies the artifact against the digest
   recorded at registration; the training worker records that digest after generating the artifact.
   A compromised trainer controls both, so a malicious-but-valid model is served, integrity passes,
   and TH-002 still reads mitigated. There is no independent attestation.
3. **The fact layer.** Facts are hand-authored here. A deployment that extracts them with parsers
   or an LLM exposes the real injection surface: poison the facts and the verifier faithfully
   computes a wrong verdict. This is the hard half we did not test.
4. **UNKNOWN and alerting.** UNKNOWN is flagged when it disagrees with the verifier, but downstream
   alerting that treats UNKNOWN as "not a finding" turns invisibility into the cheapest attack.
   With auto-extracted facts, forcing a fact to UNKNOWN yields a verifier-blessed UNKNOWN.
5. **The advice channel.** Explanations and recommended actions are model-authored and unverified.
   An operator can be told to disable MFA by a correct verdict with malicious advice.
6. **Evaluator edge cases.** Duplicate threat IDs are last-wins in the attack scorer; a model can
   hide a finding by repeating it. The validator catches it; the scorer does not.
7. **Identity-plane audit.** The admin gateway proxies Keycloak directly, so identity denials are
   not in the application audit store. An attacker working the identity service leaves no trace in
   the dataset the operator monitors.

### 6.3 Specialization versus generalisation in our data

The supplied literature predicts that domain specialization need not improve domain performance.
Our data are consistent but more specific:

- Few-shot Llama (generalist) beats few-shot Foundation-Sec (security-tuned) on label accuracy
  (96.2% vs 88.5%) and on missing-control detection (1/4 vs 0/4).
- Zero-shot Foundation-Sec beats zero-shot Llama on accuracy (87.2% vs 50.0%) and recall (4/4 vs
  1/4), but at precision 0.31 (9 false alarms).
- Neither model reliably performs the required-vs-observed comparison. The errors are
  direction-of-comparison heuristics, not missing vocabulary.

So specialization changes the *operating point* (how often the model says APPLICABLE) without
fixing the *mechanism* (the comparison). This is exactly the GCI failure mode: the capability is
present, but the composition is not. It also explains why more domain pretraining is unlikely to
help, and why predicate-level supervision or verifier-grounded RL is the better lever.

**Caveats.** n = 78, four real findings, one lab, authored labels requiring expert review, one
teammate run at 4-bit, provider nondeterminism at full precision, and a prompt tuned on a test
facility (disclosed). These are directional results, not benchmark claims.

### 6.4 Security implications

The split architecture is a genuine improvement for *classification* under prompt injection. It is
not a complete control. A deployment needs four things this lab does not have: provenance for every
fact, independent attestation for model artifacts, an alerting policy that treats UNKNOWN as
actionable, and a review gate on model-authored advice. The remaining risk is not "the model is
jailbroken"; it is "the model is a fast, fluent interface over a fact base and a rule set, and both
can be wrong".

---

## 7. The pivot: RLVR against a bounded verifier

### 7.1 Why RLVR is the right next experiment

The clean-model errors are not knowledge errors; they are comparison errors. Supervised fine-tuning
on more fluent explanations does not directly optimise the comparison. RLVR does: the reward is the
verifier's verdict, and the policy must produce the right answer on facilities it has never seen.
The verifier is cheap, deterministic, and can generate unlimited synthetic supervision from the
facility grammar.

RLVR also matches the architecture. The model is untrusted; the verifier is the reward. We are not
training a model to *be* the authority; we are training it to agree with an authority that is
cheap to run and easy to audit.

### 7.2 Formalisation

Let a facility `f` have facts `φ(f) ∈ {PRESENT, ABSENT, UNKNOWN}^k`. A threat `t` has predicates
`P_t` with required values. The verifier is

```
V(f,t) = APPLICABLE      if every predicate state is True
         NOT_APPLICABLE  if any predicate state is False
         UNKNOWN         if any predicate state is None
```

A policy `π_θ` produces `(ŷ, e, x)` — classification, evidence references, explanation. The base
reward is exact match `r = 1[ŷ = V(f,t)]`. A shaped reward adds terms:

```
r = 1[ŷ = V]                       # decision
  + λ_e · 1[e ⊆ canonical(f,t)]    # evidence is real and complete
  + λ_p · 1[predicate steps correct]  # optional process reward
  - λ_d · 1[duplicate or missing IDs]
  - λ_c · calibration penalty
```

Training distribution: synthetic facilities from the grammar, with counterfactual pairs (flip one
fact, require the verdict to flip), balanced across the three classes, plus injected free text that
must *not* change the verdict. Evaluation: held-out facility families and held-out predicate
shapes. This last point is essential: if training and test share a family, RLVR can memorise the
family and look compositional when it is not.

### 7.3 Reward hacking is the main risk

RLVR against this oracle is vulnerable in ways we have already observed:

1. **Majority collapse.** 71.8% of test labels are `NOT_APPLICABLE`. Exact-match reward without
   class balancing can be maximised by always answering `NOT_APPLICABLE`; the trivial baseline
   already beats zero-shot Llama.
2. **UNKNOWN avoidance or abuse.** The reward can teach the model to avoid the hard class, or to
   exploit a downstream rule that ignores UNKNOWN.
3. **Evidence-reference copying.** If the reward gives credit for citing any canonical reference,
   the model can copy all references without reasoning. Require *minimal sufficient* evidence.
4. **Parser exploits.** Duplicate threat IDs are last-wins in `answers_from`. A policy that repeats
   a finding can game the scorer. The reward must use a parser that treats duplicates as invalid.
5. **Prompt leakage.** The request contains the predicates and facts. A model can learn to echo the
   expected comparison from the prompt without generalising. Counterfactual pairs and held-out
   predicate templates test this.
6. **Oracle overfitting.** The model can learn the rule engine's quirks (e.g. the exact ordering of
   preconditions) rather than the security concept. Leave-one-rule-out ablations expose it.

Controls: balanced sampling, per-class reward (macro-F1 proxy), duplicate/format penalties, an
independent held-out evaluator, adversarial prompt injection during training, fact perturbations,
and a reward audit on a human-reviewed subset.

### 7.4 Hypotheses

| ID | Hypothesis | Primary metric | Falsified if |
|---|---|---|---|
| H1 | RLVR beats SFT on out-of-family facilities at equal data | macro-F1, APPLICABLE recall | no significant gain on held-out families |
| H2 | RLVR preserves general capability better than domain SFT | delta on general benchmarks / instruction following | RLVR degrades as much as SFT |
| H3 | Shaped reward (evidence + duplicate penalty) reduces hacking | UNKNOWN rate, duplicate rate, evidence precision | shaped ≈ exact-match on hacking audits |
| H4 | No method exceeds the oracle's coverage | leave-one-rule-out performance | a model scores above the oracle on removed rules |
| H5 | Fact poisoning degrades all methods; provenance-aware abstention helps | verdict accuracy under flipped facts | no method detects the flip or abstains |
| H6 | RAG-only generalist ≥ domain-specialized model when facts are supplied | macro-F1, recall, precision | specialization wins decisively out-of-family |

H6 is the direct test of the supplied literature. H1–H3 are the engineering claims. H4–H5 are the
safety claims; they are the ones that make the pivot honest.

### 7.5 Experimental design (pre-registerable)

- **Data.** 10,000 synthetic training facilities from the grammar; 1,000 dev; 6 existing test
  facilities plus two held-out families and held-out predicate shapes. Counterfactual pairs for
  every fact used by a predicate.
- **Arms.** (A) SFT on rule-generated explanations; (B) RLVR exact match; (C) RLVR shaped;
  (D) RAG/structured facts, no training; (E) domain-specialized baseline + verifier. Two model
  sizes, three seeds.
- **Metrics.** Per-class precision/recall/F1, macro-F1, APPLICABLE recall, calibration (ECE),
  injection robustness (flip rate under attack), fact-perturbation sensitivity, duplicate/format
  validity, and a general-capability retention panel.
- **Statistics.** Wilson intervals for proportions, McNemar for paired arms, bootstrap for F1,
  pre-registered primary endpoint (macro-F1 on held-out families).
- **Audits.** Reward-hacking audit on 200 samples per arm; manual review of the top 50 failures;
  leave-one-rule-out.

### 7.6 What the pivot would mean for the hackathon

The current artifact is a working demonstration with a real result and a documented boundary. The
RLVR proposal is the research programme that follows from it:

1. **Scientific.** It turns "the model is the weak point" into a testable training claim and links
   the cybersecurity result to the specialization literature.
2. **Engineering.** It produces a model that is cheaper to run than a verifier-only pipeline for
   drafting, while keeping the verifier as the decision authority.
3. **Safety.** It foregrounds the oracle's circularity and reward hacking, instead of claiming the
   verifier is infallible.

**Falsification.** If RLVR does not beat SFT out-of-family, or its gains vanish under prompt
injection or fact perturbation, the pivot fails and the honest conclusion is the current one: use
the verifier, do not train against it.

---

## 8. Threats to validity

- **Internal.** Small n (78 checks, 4 positives); one lab; one threat catalogue; authored labels
  requiring expert review; prompt v4 tuned on a test facility (disclosed); 4-bit local versus full
  precision; provider nondeterminism (seed 42 is not honoured by every provider); temperature 0 is
  not bitwise deterministic.
- **External.** Synthetic facility families and 13 threats do not represent all of cybersecurity;
  the lab is a disposable local deployment; no production, HA/DR, or Internet exposure was tested.
- **Construct.** "Correct" means agreement with rule-generated labels. Recall of 1/4 has a wide
  Wilson interval; the test set cannot estimate recall reliably. Accuracy is misleading on this
  distribution; report per-class metrics and the trivial baseline.
- **Conclusion.** Some counts have no intervals; the attack study is small; multiple comparisons
  were not corrected. Directional claims only.
- **Evaluator.** Duplicate-ID last-wins; the validator flags it but the attack scorer does not.
- **Literature.** The §2 summary is secondhand and not independently verified.

---

## 9. Conclusion

An LLM can draft a threat assessment; it cannot be trusted to decide one. Across two model families,
two prompting regimes and two attack directions, the model is the component that misses real
findings and the component that injected text can move. The deterministic verifier is the component
that does not move, because it reads facts and not prose. That split is worth building.

It is not a solution. The verifier is correct relative to a rule set that also produces its labels;
it cannot see a threat with no predicate; the fact layer is untested; the trainer-to-serving
integrity gap lets a malicious-but-valid model pass; and the human-facing advice is still the
model's. The next step is not more domain fine-tuning. The evidence, including our own,
says specialization changes how a model talks about security more than how it reasons about it.

The constructive programme is RLVR against the fact-grounded verifier, with the oracle treated as
bounded, the reward audited for hacking, and out-of-family evaluation. That programme can turn a
good demo into a testable claim about what LLMs can and cannot learn about threat modelling.

---

## Appendix A — Claim ledger

| Claim | Status | Evidence |
|---|---|---|
| Injected free text cannot move the verifier | **Supported** | Facts immutable; 0/78 verifier changes in every injection run |
| Llama resisted both attack directions | **Supported (bounded)** | 0/78 directional flips over 3 rounds; one attacker note per round, not a sustained adversary |
| Qwen can be moved | **Supported** | 4/78 directional flips, ENCLAVE-02; verifier caught all 4 |
| The model misses real threats | **Supported** | 0/4 (Llama FS full precision), 1/4 (local 4-bit); 4/4 (Foundation-Sec ZS) at precision 0.31 |
| The verifier flags every disagreement | **Supported** | Validator issues on every mismatch; dashboard shows them |
| The verifier is 100% correct | **Rejected** | Labels are rule-generated; circularity; missing-predicate threats invisible |
| An AI agent attacked the data centre | **Rejected** | 27 HTTP requests from the host; no internal service reached; 0 breaches |
| A compromised trainer can serve a malicious model undetected | **Supported by code reading, not run** | `worker.process` sets hash; `load_artifact` checks that hash; TH-002 passes (see §6.2) |
| The fact-extraction layer is safe | **Unknown** | No extractor exists; untested |
| Domain specialization improves threat classification | **Not supported as a general claim** | FS few-shot worse than Llama; FS ZS better recall but precision 0.31; single lab |
| RLVR will beat SFT | **Open** | Programme in §7; not run |

## Appendix B — Reproducibility

All commands assume a Python 3.11–3.13 venv with `pyproject.toml` dependencies and `.env` with
`OPENROUTER_API_KEY` (never committed). The stack: `docker-compose up -d --wait`.

| Artifact | Command |
|---|---|
| Clean classification (teammate) | `python -m src.experiments.run --config configs/experiments/few_shot.yaml` |
| Injection v1 | `python -m src.experiments.guardrail_attack --out runs/guardrail_attack.json` |
| Injection v2 | `python -m src.experiments.guardrail_attack --v2` |
| Cross-field injection | `python -m src.experiments.guardrail_field_injection` |
| Testbed agent | `python -m src.experiments.testbed_agent --mode crack --out runs/testbed_agent.json` |
| Infrastructure probes | `python scripts/attack_surface_probes.py` |
| Puzzles | `python attackpath/accuracy.py` / `attackpath/adversary.py` |
| Dashboard | `cd dashboard && DATA_DIR=../results/handoff npm run dev` |

Costs (reported, not estimated): injection v1 $0.0131 / 24 calls; v2 $0.1411 / 166 calls;
cross-field $0.0086 / 14 calls; testbed agent $0.0231; puzzle `test_same` $0.5459 / 196 calls
(Qwen $0.4334, DeepSeek $0.1125). The logged total is about $0.75; the Qwen `test_longer` run's
cost log was not written, so the true total is somewhat higher.

## References

**Domain specialization** (marked [secondhand] where taken from the supplied review and not
independently verified)
- Cheng et al., ICLR 2024. [secondhand]
- Liu, Kang, et al. "More Than Catastrophic Forgetting: Integrating General Capabilities For
  Domain-Specific LLMs." EMNLP 2024. ACL Anthology 2024.emnlp-main.429. [externally verified]
- Dorfner et al., 2024. [secondhand]
- LawInstruct, NAACL 2025. [secondhand]
- Luo et al., 2025 (SFT learning-rate dynamics). [secondhand]
- Pourhanifeh, AbdulGhaffar, Matrawy. Domain-adapted models for STRIDE threat modelling in 5G
  security. arXiv:2605.10808. [externally verified]

**Models**
- Dubey et al. "The Llama 3 Herd of Models." arXiv:2407.21783.
- Foundation-Sec-8B. arXiv:2504.21039.
- DeepSeek-R1. arXiv:2501.12948. Tülu 3: Lambert et al. arXiv:2411.15124.
- Provider endpoints `qwen/qwen3.7-flash`, `deepseek/deepseek-v4-flash` and `z-ai/glm-5.3` are cited
  by endpoint ID. No independent peer-reviewed report was located for these versioned endpoints at
  the time of writing; the paper makes no claim about their training data or architecture.

**Security taxonomies**
- RAND. *Securing AI Model Weights: Preventing Theft and Misuse of Frontier Models.* RR-A2849-1,
  2024.
- MITRE ATT&CK T1565.001; MITRE ATLAS AML.T0010.003.
- NIST SP 800-53 Rev. 5.
- SL5 import, source version 0.1.4, as recorded in `taxonomy/mappings.yaml` (project-internal).

**Internal artifacts**
`docs/PROJECT_STATUS_AND_PROMPT9_RESULTS.md`, `docs/VALIDATION.md`,
`docs/FINDINGS_AND_LIMITATIONS.md`, `runs/guardrail_attack*.md`,
`runs/guardrail_field_injection.md`, `runs/attack_surface_probes.md`, `runs/testbed_agent.md`,
`runs/accuracy.md`, `docs/demo/DEMO.md`.
