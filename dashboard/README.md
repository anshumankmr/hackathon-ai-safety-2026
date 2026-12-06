# Threat verdict dashboard

Local React view of `*_verified.jsonl` files written by `scripts/verify_model_predictions.py`. The verifier uses the same rules that produced the labels, so a correction count is how often the model disagreed with that check.

```sh
cd dashboard
npm install
npm run dev
```

Opens at http://127.0.0.1:5173 and reads `dashboard/sample` by default. Tabs: Threat verdicts, Guardrail attack, Puzzle robustness, and Testbed agent. The last three read `runs/*.md` when those reports exist. Point threat verdicts at a folder of verifier output with either of these:

```sh
DATA_DIR=../results/handoff npm run dev
npm run dev -- --data ../results/handoff
```

The sidebar can also open `*_verified.jsonl` files from disk. `dashboard/sample/sample_mock_verified.jsonl` is a fixture so the page is not empty: the verifier labels come from the dataset rules, and the model labels are not a measured run. The page labels that run `SAMPLE - not a real run`.

`scripts/attack_to_verified.py` writes `results/attack/llama_clean_verified.jsonl` and `results/attack/llama_attacked_verified.jsonl` from `runs/guardrail_attack.json`. Rows that include both a clean and an attacked answer show both, plus the clean repeat. An `attack changed answer` badge marks a flip. A grey `also varies without attack` badge marks a threat that also changed between the two clean runs. The injected note sits in a collapsible box at the top of each facility.

```sh
DATA_DIR=../results/attack npm run dev
```
