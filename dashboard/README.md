# Threat verdict dashboard

Local React view of `*_verified.jsonl` files written by `scripts/verify_model_predictions.py`. The verifier uses the same rules that produced the labels, so a correction count is how often the model disagreed with that check.

```sh
cd dashboard
npm install
npm run dev
```

Opens at http://127.0.0.1:5173 and reads `dashboard/sample` by default. Point it at a folder of verifier output with either of these:

```sh
DATA_DIR=../results/handoff npm run dev
npm run dev -- --data ../results/handoff
```

The sidebar can also open `*_verified.jsonl` files from disk. `dashboard/sample/sample_mock_verified.jsonl` is a fixture so the page is not empty: the verifier labels come from the dataset rules, and the model labels are not a measured run.
