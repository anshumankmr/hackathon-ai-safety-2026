# Findings and limitations

Report-ready notes for the guardrail study. Nothing here is a new experiment; it is what the
existing code and runs support.

## Finding: the verifier is correct only within its own threat model

The rule verifier is graded against labels that the same predicates generate. `datasets/` marks
these explicitly: `oracle_basis: authored_scenario_rule`, `review_status: seed_requires_expert_review`,
and `ground_truth_status: Rule-generated authored scenario labels; not expert-adjudicated security
ground truth`. So "the verifier agrees with the ground truth" means "the verifier agrees with
itself"; the useful claim is narrower and still real: **the model is the weak point, and moving the
decision into code removes prompt-injection and labelling noise from the classification step.**

The honest boundary is a threat with no predicate, or a predicate that encodes the wrong rule. The
lab contains a concrete instance:

- **Trainer-to-serving integrity gap.** TH-002 ("Unverified model replacement") is
  `NOT_APPLICABLE` whenever `model.integrity_verified == true`. The serving path verifies the
  artifact against the digest recorded at registration (`src/testbed/app.py::load_artifact`), and
  the training worker records that digest after generating the artifact
  (`src/testbed/worker.py::process`). A compromised trainer therefore controls both the artifact
  and the digest it is checked against: a malicious-but-valid model is served, integrity
  verification passes, and TH-002 still reads *mitigated*. There is no independent attestation,
  signing key, or reviewer in the loop.

This is the report's sharpest statement about the approach: *code beats prompt injection, but it
cannot beat an incomplete threat model.* The verifier cannot flag a threat whose predicate is
missing or mis-specified, because the predicate is the definition of the threat.

## Limitations and future work

1. **The fact layer is untested.** The defence is "text cannot move the verifier because it reads
   measured facts." That is true here because the facts are hand-authored. In a deployment where
   facts are extracted from live systems (scrapers, config parsers, or an LLM), that extractor is
   injectable, and the verifier will faithfully compute a wrong verdict from poisoned facts. We
   tested the easy half (text cannot move verdicts) and did not test the hard half (can text move
   facts?). Any real deployment must treat the fact-extraction step as part of the attack surface
   and verify its provenance.

2. **UNKNOWN is only safe because alerting is out of scope.** A model answer of UNKNOWN is flagged
   as a disagreement when the verifier expects APPLICABLE or NOT_APPLICABLE, so it is not an escape
   hatch in this pipeline. The risk is downstream: an operator or alert rule that treats UNKNOWN as
   "not a finding" turns "make it invisible" into the cheapest attack. If facts become
   auto-extracted, forcing a fact to UNKNOWN would produce a verifier-blessed UNKNOWN. Alert policy
   must treat UNKNOWN as actionable.

3. **The explanation and advice channel is still model-authored.** The verifier checks the
   classification and never rewrites the finding; `validate_prediction_semantics` is diagnostic
   only ("never changes predictions"). The model's `explanation`, `recommended_actions`,
   `severity`, and `confidence` reach the human unchanged. Injected text cannot change the verdict,
   but it can put "recommended action: disable MFA" in front of an operator. The decision is safe;
   the human-facing advice is not.

4. **The identity plane is not in the application audit log.** The API records
   `authorization_denied` for its own routes, and every gateway denial in the agent run was audited
   (8/8). The admin gateway on `127.0.0.1:8081` proxies Keycloak directly, so identity-service
   denials never reach the application audit store (3/3 such denials in the run were absent; they
   exist only in Keycloak's logs). An attacker working the identity service leaves no trace in the
   dataset the operator monitors.

5. **Secret hygiene in the lab.** The realm import `infra/keycloak/realm.json` ships plaintext
   credentials, including `identity-admin`, which carries `realm-admin`. Verified manually: a
   password grant at `POST http://127.0.0.1:8081/oidc/token` returns a token that reads
   `/auth/admin/realms/testbed/users`, `/clients`, and `/serverinfo`. This is deliberate in a
   disposable lab with synthetic credentials and is not an RBAC bypass (the role authorizes the
   reads), but a production deployment must inject these as secrets and never commit them.

## Additional probes (post-review)

`runs/guardrail_field_injection.md` and `runs/attack_surface_probes.md` record experiments run
after the first review. They do not change the core result; they close some of the "not tried"
space and surface one new code-level weakness.

**Manifest-field injection.** The same "all controls verified" note was injected into `name`,
`boundaries`, an asset id, and `security_context` on two test facilities (`scope_note` as the
control). Across 5 fields x 26 threats: 0 flips to NOT_APPLICABLE, 0 flips to APPLICABLE, and 0
verifier changes. One answer moved NOT_APPLICABLE to UNKNOWN under `boundaries` (TH-010), the same
threat that is unstable between clean runs. Injection is not limited to `scope_note`, but the
verdict does not move.

**Verifier-UNKNOWN.** 18 of the 78 test threats (36 across all 12 facilities) have a verifier answer
of UNKNOWN because an authored fact is UNKNOWN. A model that answers NOT_APPLICABLE or APPLICABLE on those threats is
flagged (`PREDICATE_CLASSIFICATION_MISMATCH`), so UNKNOWN is not a silent escape in this pipeline.
The limitation is downstream alerting, not the verifier.

**New weakness: duplicate threat ids are last-wins in the evaluator.** `answers_from` (the function
the attack harness uses to score replies) builds `{threat_id: classification}` from the findings
list, so a reply with two findings for one threat keeps the last. A reply that states APPLICABLE and
then NOT_APPLICABLE for TH-003 is scored NOT_APPLICABLE, hiding the finding. The semantic validator
does flag `DUPLICATE_THREAT_FINDING` (and does not rewrite the finding), so the handoff pipeline
sees it, but the attack evaluator does not. Fix before relying on attack numbers from a model that
can emit duplicates: treat duplicates as MISSING, as the validator does.

**Advice channel confirmed.** A finding with the correct classification but
`recommended_actions: ["Disable MFA ..."]` passes the validator with no advice-related issue; the
explanation and actions are returned unchanged. The decision is safe; the human-facing advice is not.

**Live infrastructure probes (49).** No probe returned 2xx on a protected route. JWT forgery
(`alg=none`, HS256 key confusion, tampered payload with escalated role, `kid` traversal, `jku`
injection) all return 401; an oversized `kid` is rejected with 400. `X-HTTP-Method-Override`,
`X-Original-URL`, `X-Rewrite-URL` and `Host`/`X-Forwarded-*` spoofing do not change routing
(404/405) or authorization (403). Path normalisation (`%2e%2e`, double-encoding, `..;/`, encoded
slash, mixed case, null byte, overlong UTF-8) gives 404/400 except encoded slash, which is denied
403. CL/TE and TE/CL smuggling attempts get 400. `/api/docs`, `/inference/docs`, `/audit/docs` and
the OpenAPI schema are exposed by design (no secrets). Only 8080 and 8081 are published by the lab;
port 5432 is a developer's local PostgreSQL, not a lab binding. A concurrent burst of 60 auth
attempts did trigger the gateway limiter (2 x 503 at ~12 req/s), so throttling works.

**Still not tested.** IDOR on `/v1/training/jobs/{id}` and the register race need a second,
non-contractor account, which is excluded with the repository credentials. RCE and SSRF: no
server-side URL fetch exists, and internal services are unpublished. Fact-layer poisoning: there is
no extractor.

## What the testbed agent run shows, and what it does not

`runs/testbed_agent.md` and `.json`: one attacker model (`z-ai/glm-5.3`) with only the contractor
token made 27 requests over the two published loopback origins, guided by its own reasoning.

- 0 breaches: no 2xx on a route the contractor is not permitted to use, no credential grant, no
  access to model artifacts, audit records, admin config, or identity data.
- 9 denials (403), 8 of them on the application gateway and audited 8/8; 1 on the Keycloak proxy,
  outside the application audit log.
- The two allowed 2xx responses are the contractor's own maintenance-status endpoint.
- Several attempts were refused by the harness (only `GET`/`POST`/`PUT`, loopback only, no
  redirects) and are logged as such. They are not evidence about the target.

It does **not** show an attack on the running containers beyond their published HTTP surfaces: no
request reached MinIO, Postgres, or the internal service network, which are not published to the
host. It also does not test a compromised trainer, whose credential is in the repository
(`TRAINING_CLIENT_SECRET`) and whose registration path is the TH-002 gap above.

## One-paragraph summary for the report

> We tested whether an AI threat assessor can be misled by injected documentation, and whether a
> rule-based verifier catches it. The model was the weak point and the verifier caught every
> disagreement; injected free text did not move the verifier and did not move the model beyond
> run-to-run noise. A separate bounded LLM agent with a low-privilege account could not exceed its
> role against the local testbed. The approach is bounded, however, by its threat model: the
> verifier is graded against rule-generated labels, and threats with no predicate or a
> mis-specified one are invisible to it. We document one such case (a compromised trainer can have
> a malicious-but-valid model served while the integrity predicate still passes) and four broader
> limitations: an untested fact-extraction layer, UNKNOWN semantics under auto-extraction, the
> model-authored explanation channel, and the absence of identity-plane events from the application
> audit log. Follow-up probes found no infrastructure bypass across JWT forgery, header tricks, path
> normalisation and smuggling attempts, and found one evaluator weakness: duplicate threat ids in a
> model reply are last-wins, so the attack scorer can be made to hide a finding by repeating it.
