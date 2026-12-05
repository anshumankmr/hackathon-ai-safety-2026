# Attack-path harness (prototype)

    pip install pyyaml pytest
    pytest -q
    python run.py                      # random-walk baseline
    python run.py --model <hf-model>   # needs transformers, torch, accelerate

| File | Job |
|---|---|
| scenarios/*.yaml | Incident graphs: actions, preconditions, effects, controls |
| core.py | Checker, exhaustive search, fix ranking, model-facing description |
| propose.py | Random baseline and Hugging Face model |
| run.py | Vulnerable and patched runs, scorecard, JSONL log |
| train_env.py | Synthetic training graphs and RLVR reward |
| guess.py | How often cheap random strategies solve a split |

Training sketch (not run here):

    from datasets import Dataset
    from trl import GRPOTrainer, GRPOConfig
    from train_env import dataset, reward
    GRPOTrainer(model="<small-model>", reward_funcs=reward,
                train_dataset=Dataset.from_list(dataset(5000)),
                args=GRPOConfig(output_dir="out", max_completion_length=512, save_steps=200)).train()

Evaluate longer paths with dataset(n, depth=8, offset=100000).

## Limits
- Scenarios are hand-abstracted from public reports and not reviewed by the affected organisations.
- NEAR AI's lateral movement steps are assumptions.
- Recovering a known path is a regression test, not prediction.
- Nothing here runs or tests an exploit.
- Synthetic graphs are symbolic and a short program solves all of them (see TRAINING.md).

## Updated RLVR data

See [TRAINING.md](TRAINING.md) for the harder deterministic generator, explicit
unsolvable rewards, structurally disjoint 5,000/500/500 splits and unpruned report.
The original single-chain generator remains only for backwards compatibility;
new `dataset()` rows include the harder `graph` column consumed by `reward`.
