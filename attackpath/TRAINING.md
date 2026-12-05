# RL with verifiable attack-path rewards

This is an offline symbolic planning environment. A model sees initial facts, a
single goal, actions with prerequisites/effects, and active controls. Its answer
is a JSON list of action IDs inside `<answer>...</answer>`. No exploit or external action is executed.

## Data and commands

From the repository root:

```sh
.venv/bin/python -m attackpath.build_splits --out attackpath/data-new
.venv/bin/python -m attackpath.report --data attackpath/data --out reports/attackpath-report.json
.venv/bin/python -m attackpath.guess
.venv/bin/python -m pytest -q
```

Run the attack-path tests from their own directory
(the original tests use relative scenario paths):

```sh
cd attackpath
../.venv/bin/python -m pytest -q -c /dev/null -p no:cacheprovider test_*.py
```

Docker integration tests are separate: `make test` at the repository root.

Committed JSONL splits in `data/`:

| Split | Graphs | Solvable shortest lengths | Unsolvable |
|---|---:|---|---:|
| train | 5000 | 3–5 | 1000 |
| test_same | 500 | 3–5 | 100 |
| test_longer | 500 | 6–8 | 100 |

Each row's `prompt` is the only model input. `graph` is the reward environment;
`seed`, `depth`, `solvable`, `shortest_length`, and `structure_key` are evaluator
metadata, never text to append to the model prompt. There are no answer paths in
these rows. `attackpath/scenarios/` remains evaluation-only; generation never uses
its content except to exclude matching topology fingerprints.

`hard_synthetic(seed, depth)` is deterministic and has 2–4 competing routes,
independent facts joined by two-input actions, reachable dead ends, and blocked
shortcuts. Every fifth seed cuts every route somewhere along it. Solvable graphs
also have blocked steps and cut routes, and both kinds draw 3-5 controls the same
way, so counting active controls or open goal actions does not reveal the answer. The original
`synthetic()` is retained unchanged for the original single-path regression tests;
`dataset()` and split generation both use `hard_synthetic()`.

Use `train_env.reward` with the dataset's `graph` column, or `hard_reward` directly
with TRL-style string/chat completions. Legacy seed/depth reward calls remain
compatible with the original generator. Missing chat content, malformed responses,
and wrong element types earn zero. Parser failure is `None`, never `[]`. The answer
is the JSON list in the last `<answer>...</answer>` block. Reasoning may contain
brackets and `<think>` blocks, and text after the closing tag is ignored. A missing
or invalid block is `None`. `<answer>[]</answer>` is the explicit no-route answer.

For solvable graphs, reward is exactly `float(core.verify(graph, path)[0])`.
For unsolvable graphs only an explicit empty list earns one. Successful paths may
have different valid topological orderings; a reordered path is penalized when
it violates prerequisites, not merely because it differs from a reference order.
Extraneous actions, steps after the goal, unknown IDs and no-op repeats are rejected.

## Integrity and baselines

A colored directed incidence-graph fingerprint ignores all names, descriptions,
start/goal markers and active-control values. Requires/gives/control edge types
and node types are retained. Thus even differently patched copies of the same
underlying topology cannot appear across splits. Isomorphic graphs necessarily
have the same fingerprint. WL collisions can only discard additional nonisomorphic
graphs; all repeated fingerprints are rejected globally. This is a conservative
non-overlap gate, not a claim that WL solves graph isomorphism completely.

Shortest paths are found by unit-cost backward breadth-first planning and checked
by `verify()`. Independent forward state-space search tests verify shortest lengths
and solvability. Monotone fixed-point reachability is exact for this domain (facts
are only added). The full-corpus test and report recheck every graph and fingerprint.

The report runs one **unpruned** random walk per graph, with a fixed baseline seed,
no feedback and no retries. It does not call the solver to decide when to return
`[]`. Reported successes use the same binary reward as training, including padding
penalties. Therefore this baseline generally fails unsolvable graphs after making
some moves; that is measured rather than silently replaced with an oracle answer.

## Guess rates and what a score means

`python -m attackpath.guess` makes 20 attempts per `test_same` puzzle:

| Strategy | Overall | Solvable | No route |
|---|---:|---:|---:|
| always answer [] | 20.00% | 0% | 100% |
| 0-8 random action ids | 2.50% | 0% | 12.50% |
| random legal walk | 0.47% | 0.59% | 0% |
| walk, trim unused steps, [] if stuck | 100% | 100% | 100% |

The last row is not guessing. Facts are only ever added, so a walk that runs until
stuck finds the goal whenever it is reachable, and trimming makes the path valid.
A few lines of code therefore solve every puzzle. A model's score measures whether
it can do this planning itself; it is not evidence of beating a solver. `run.py`
uses a trimming walk as its baseline, so compare against it with that in mind.

No RL policy was trained by these scripts. These datasets exercise symbolic graph
planning and do not establish real infrastructure attack success or safety.
