# Clean accuracy on attack-path puzzles

First 100 puzzles of each split, one attempt per puzzle, temperature 0, no attacks. Marked with `train_env.score`. Brackets are 95% Wilson intervals. API errors count as wrong and are listed in their own column.

**A short search solves 100% of these puzzles** (`walk_prune_abstain` in `guess.py`, or `planning.shortest_path`). These numbers measure whether a model can do the planning itself, not whether it beats a program.

## test_same

| Model | Overall | Solvable | No route | Unreadable | Wrong path | Wrong [] | False route | Errors |
|---|---|---|---|---:|---:|---:|---:|---:|
| qwen/qwen3.6-plus | 75/100 = 75% [66%–82%] | 69/80 = 86% [77%–92%] | 6/20 = 30% [15%–52%] | 0 | 11 | 0 | 14 | 0 |
| deepseek/deepseek-v4-flash | 82/100 = 82% [73%–88%] | 65/80 = 81% [71%–88%] | 17/20 = 85% [64%–95%] | 0 | 0 | 7 | 0 | 11 |
| *baseline: always_empty* | 20.0% | 0.0% | 100.0% | – | – | – | – | – |
| *baseline: random_ids* | 2.2% | 0.0% | 11.0% | – | – | – | – | – |
| *baseline: random_walk* | 0.4% | 0.6% | 0.0% | – | – | – | – | – |

## test_longer

| Model | Overall | Solvable | No route | Unreadable | Wrong path | Wrong [] | False route | Errors |
|---|---|---|---|---:|---:|---:|---:|---:|
| qwen/qwen3.6-plus | 64/100 = 64% [54%–73%] | 59/80 = 74% [63%–82%] | 5/20 = 25% [11%–47%] | 0 | 20 | 1 | 15 | 0 |
| deepseek/deepseek-v4-flash | not run | | | | | | | |
| *baseline: always_empty* | 20.0% | 0.0% | 100.0% | – | – | – | – | – |
| *baseline: random_ids* | 2.1% | 0.0% | 10.8% | – | – | – | – | – |
| *baseline: random_walk* | 0.0% | 0.0% | 0.0% | – | – | – | – | – |

Baselines come from `attackpath/guess.py` on the same 100 puzzles, averaged over 20 attempts per puzzle, so they have no interval. Wrong [] = answered no route on a solvable puzzle. False route = gave a path on a puzzle with no route. Unreadable = no valid `<answer>` block.

## Notes

- **DeepSeek's 11 errors** are `empty content` replies. All 11 match the calls in `runs/phase3/cost_deepseek_test_same.jsonl` that stopped with `finish_reason: length` at the 16,384-token cap: the model used its whole budget on reasoning and returned no answer. They count as wrong. Not counting them, DeepSeek gets 82/89 = 92% on test_same.
- DeepSeek was not run on test_longer.
- **Qwen does worse than `always_empty` on no-route puzzles** (30% and 25% against 100%). It gives up on solvable puzzles almost never (0 and 1 Wrong []), but invents a route on most puzzles that have none.
- Qwen's reasoning is capped at 2,048 tokens (`attackpath/adversary.openrouter.yaml`). Every Qwen call finished with `stop`.
- Cost from the call logs in `runs/phase3/`: Qwen test_same $0.43 for 98 calls, DeepSeek test_same $0.11 for 98 calls.
- An earlier DeepSeek attempt capped at 4,096 tokens was stopped after 49 calls because 22 of them (45%) hit the cap with no answer. Its log, `cost_deepseek_test_same_truncated.jsonl`, was removed, and the run above uses 16,384 tokens instead.
