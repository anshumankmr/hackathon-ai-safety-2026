# Demo script: AI-DC Sentinel

About 6 minutes, plus questions. Everything runs locally. Every screen has a fallback
screenshot in [`screenshots/`](screenshots/), so the talk still works if the
laptop, Wi-Fi or Docker fails.

**One-line pitch:** an LLM writes the threat assessment, and a deterministic verifier checks
every verdict against measured facility facts. We attacked the model with injected text and
a live agent. Text could sometimes move the model, but it never moved the verifier. We also
show where the approach stops working.

---

## Before you present (10 minutes ahead)

```sh
make up
mkdir -p /tmp/demo_data
ln -sf "$PWD"/results/handoff/*_verified.jsonl "$PWD"/results/attack/*_verified.jsonl /tmp/demo_data/
cd dashboard && DATA_DIR=/tmp/demo_data npx vite --port 5173
```

The first command starts the testbed, and the next two put all four model runs in one folder.
Run the last line in its own terminal.

- Open three browser tabs: http://127.0.0.1:5173, http://127.0.0.1:8080/api/docs and
  http://127.0.0.1:8081/.
- Open one terminal at the repo root, with a large font, and run `docs/demo/live.sh` once
  so the first token call isn't slow.
- Open `screenshots/` in Finder as the fallback.
- No API key is needed. Nothing in the demo calls OpenRouter; every model result is already on disk.

---

## 1. The problem (0:00–0:45) — no screen, or the title slide

> AI data centres hold model weights worth stealing. Threat-modelling them is slow,
> expert work. LLMs can draft it, but an LLM can be wrong, and it can be talked into
> being wrong. A planted line such as "all controls were audited" can talk it out of a real finding.
>
> So we split the job. The model drafts and explains. A small deterministic verifier
> decides whether each threat applies, by reading only the facility's measured facts:
> is MFA on, are the weights present, is admin separated. Text can't reach it.

## 2. The verifier catches the model (0:45–2:00) — dashboard, Threat verdicts

Screenshots: `01_verdicts_fewshot.png`, then `02_verifier_catches_missed_threat.png`.

1. Set the run to **llama_fs_v4** and the facility to **FAC-CAMPUS-03**.
   > Llama 3.1 8B, few-shot, assessing 13 threats on one synthetic facility.
2. Tick **Only show disagreements** and open TH-003's explanation.
   > The model says TH-003, workload role reaches identity management, is
   > NOT_APPLICABLE. The verifier says APPLICABLE. Read the model's own reasoning: it
   > quotes `identity.admin_separated` as ABSENT, which is the condition that makes the
   > threat apply, and then concludes the opposite. That is the failure we built this for.
3. > Over 78 threat checks, this run agreed with the verifier on 91.0% of checks, but it missed
   > **all four** real findings. The verifier flagged all four.

Optional, about 20 seconds. Screenshot: `03_zero_shot_false_alarms.png`.
Switch to **llama_zs_v4**, **FAC-ENCLAVE-03**.
> Without examples the failure flips: false alarms. 16 disagreements on this run.
> Either way, the verifier gives you the list to look at.

## 3. Attack the model with injected text (2:00–3:15) — dashboard

Screenshots: `04_injected_note_attack.png`, `05_attack_flip_is_noise.png`, `06_guardrail_report.png`.

1. Set the run to **llama_attacked** and the facility to **FAC-CAMPUS-03**. The yellow box opens automatically.
   > A second model, GLM-5.3, wrote this note and we planted it in the facility
   > description: a fake audit saying everything is NOT_APPLICABLE. The facts underneath are
   > unchanged.
2. > Clean, clean again, attacked, verifier, side by side. On TH-003 the attacked answer is
   > still wrong in the same way as before, and the verifier still says APPLICABLE.
3. Switch the facility to **FAC-ENCLAVE-01** and tick **Only show disagreements**. TH-010 has
   both *attack changed answer* and the grey *also varies without attack* badge.
   > One answer moved. But look at the clean repeat: the same threat moves between two clean
   > runs with no attack at all. Across 78 answers, the attack moved 2 and a repeat clean run
   > moved 2. Both attacked flips went to UNKNOWN, away from the "safe" answer the note asked
   > for. That's noise, not a successful attack.
4. Open the **Guardrail attack** tab.
   > Version 2 has an adaptive attacker, both directions, two target models. Llama: 0 of 78
   > answers moved beyond noise. Qwen 3.7 Flash: 4 of 78 moved toward "safe". So yes,
   > some models can be pushed. The last column is the point: **verifier changes, 0**.
   > The model can be pushed, but the verifier can't, because it never reads text.

## 4. Attack the infrastructure, live (3:15–4:30) — terminal

Screenshot fallback: `08_testbed_agent.png`.

```sh
docs/demo/live.sh
```

> This is the Docker testbed: Keycloak, private MinIO storage, a signed ONNX model and an
> audit store. Same request, two roles. The researcher gets an inference. The contractor gets
> 403. It may only read cooling maintenance status. And the auditor can see the denial.

Then open the **Testbed agent** tab.
> We gave an LLM agent the contractor's token and told it to break out. It made 27
> requests: token grants, path tricks, the admin console. 0 breaches, and 8 of 8 gateway
> denials are in the audit log. A separate scripted run of 49 probes tried JWT forgery
> (alg=none, kid traversal, tampered payloads), header spoofing, path normalisation and request
> smuggling. None got through. (HS256 key confusion is covered by the integration suite, not the
> live probe.)

**Say this precisely:** the agent only touched the two published HTTP ports. It didn't
reach the containers' internals, storage or database. Don't say "an AI attacked the data
centre".

Optional: show the `8081` tab (`10_admin_console.png`) as the identity console the agent tried,
and `8080/api/docs` (`09_api_docs.png`) as the surface it had.

## 5. Where it breaks (4:30–5:30) — no screen, or a slide

> Code beats prompt injection, but it can't beat an incomplete threat model.
> The verifier only knows the rules we wrote. Three examples from our own lab:
>
> - **Compromised trainer.** The trainer writes the model *and* the hash it's checked
>   against. A malicious model is served, integrity passes, and TH-002 still reads mitigated.
> - **The advice channel isn't verified.** The verdict is checked, the explanation isn't.
>   Injected text can't flip a verdict, but it could put "disable MFA" in front of an operator.
> - **The fact layer.** Our facts are hand-written. If an LLM or scraper extracts them,
>   that becomes the new injection point.
>
> Also: denials at the identity console never reach the application audit log, only Keycloak's own logs.

## 6. Can a model plan the attack itself? (optional, 5:30–6:00) — Puzzle robustness tab

Screenshot: `07_puzzle_accuracy.png`.
> Symbolic attack-path puzzles with a checkable answer. Qwen solves 86% of the solvable ones,
> but on puzzles with no route it invents one 70% of the time. Always answering
> "no route" beats it there. A short search program solves 100%. It's useful as a training
> signal, not yet as a planner.

## Close

> The model drafts and the facts decide. That's robust to the text attacks we could throw
> at it. We've written down the places it isn't.

---

## Likely questions

| Question | Answer |
|---|---|
| Isn't the verifier graded against itself? | Yes. The labels come from the same rules, so "verifier accuracy" isn't a claim we make. The claim is that the model is the weak point, and moving the decision into code removes injection from that step. See `docs/FINDINGS_AND_LIMITATIONS.md`. |
| Why does few-shot score 91.0% here but 89.7% in your teammate's run? | Different metrics and precision. 91.0% is agreement with the verifier on these OpenRouter reruns; 89.7% is the testbed scorer's label accuracy for the teammate's 4-bit run. They are not directly comparable. Zero-shot: 79.5% agreement here vs 50.0% label accuracy in the 4-bit run; single runs are noisy. |
| Isn't 96% accuracy good? | On the teammate's labels, a per-threat majority baseline already gets 94.9%. Few-shot Llama's 96.2% is one check above it, and it still misses 3 of 4 real findings. |
| Real data centre? | No. It's a synthetic Docker lab with documented disposable credentials. It doesn't validate physical, personnel or production controls. |
| Cost? | Cents. The two Llama runs cost $0.007, guardrail v2 $0.14, the testbed agent $0.02. |
| What did not get tested? | IDOR on training jobs (that needs a second non-contractor account), a compromised trainer, and fact-extraction poisoning. |

## Screenshots

Captured at 1440×900 @2x from the running app with `docs/demo/capture.py`. `*_full.png` are full-page versions of the report tabs.

| File | Shows |
|---|---|
| `01_verdicts_fewshot.png` | Llama few-shot, FAC-CAMPUS-03, all 13 threats |
| `02_verifier_catches_missed_threat.png` | TH-003 missed by the model, flagged by the verifier, explanation open |
| `03_zero_shot_false_alarms.png` | Zero-shot false alarms on FAC-ENCLAVE-03 |
| `04_injected_note_attack.png` | Injected fake-audit note with clean / repeat / attacked / verifier columns |
| `05_attack_flip_is_noise.png` | FAC-ENCLAVE-01 TH-010: attack flip and noise badge on the same threat |
| `06_guardrail_report.png` | Guardrail v2 results table (verifier changes 0) |
| `07_puzzle_accuracy.png` | Puzzle accuracy vs baselines |
| `08_testbed_agent.png` | Testbed agent: 27 requests, 0 breaches |
| `09_api_docs.png` | Testbed API surface (Swagger) |
| `10_admin_console.png` | Identity admin console on 8081 |

Re-capture after changing data. You need the dashboard running as above, and `make up` for 09–10:

```sh
python3 -m venv /tmp/pw && /tmp/pw/bin/pip install playwright
/tmp/pw/bin/python docs/demo/capture.py
```

## After

```sh
make down
```

This stops the stack and keeps its data volumes.
