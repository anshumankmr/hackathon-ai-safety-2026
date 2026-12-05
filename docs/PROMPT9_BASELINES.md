# Prompt 9: zero-shot and few-shot baselines

Zero-shot assesses each test facility using its facility record and linked threat scenarios without labelled demonstrations. Few-shot uses the same inputs and frozen System Prompt v2 plus exactly three labelled demonstrations selected deterministically from the train split. Selection prefers APPLICABLE, NOT_APPLICABLE and UNKNOWN coverage and requires distinct training facilities. Dataset labels are authored seed labels requiring expert review; they are not expert-adjudicated ground truth. Neither condition changes model weights.

Run from the repository root. Start with CPU-only mock inference:

```bash
python -m src.experiments.baseline_runner --config configs/experiments/zero_shot.yaml --limit 1 --mock --output-dir reports/prompt9/mock-zs
python -m src.experiments.baseline_runner --config configs/experiments/few_shot.yaml --limit 1 --mock --output-dir reports/prompt9/mock-fs
```

For real inference, ensure the configured model is cached and run the same commands without `--mock`. Results are written incrementally to `predictions.jsonl`; failures go to `failures.jsonl`; run settings and prompt hash are written to `metadata.json`. Use `--resume` with the same output directory to skip successfully completed facility IDs and append retries for failures. Existing output directories are never silently overwritten. `--limit 1` bounds the initial smoke run.

The runner filters facilities by the configured `facility_split` (`test`), joins only scenarios for that facility, and never loads test ground-truth records into prompts. Few-shot labels are selected only when both label and facility are train split. Model and generation settings are read from `configs/model.yaml`; both experiments reference the same frozen `configs/prompts/system_prompt_v2.txt`.
