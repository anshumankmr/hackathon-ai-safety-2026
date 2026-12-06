"""Clean accuracy on the puzzle splits, no attacks. One attempt per puzzle.

Reuses the adversary harness for model calls (openai_target, puzzle_text, SYSTEM)
and train_env.score for marking.

    python -m attackpath.accuracy run --config attackpath/adversary.openrouter.yaml \
        --target qwen/qwen3.6-plus --split test_same
    python -m attackpath.accuracy report --targets qwen/qwen3.6-plus ...
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import tempfile

if __package__:
    from .adversary import SYSTEM, ChatError, load_config, openai_target, puzzle_text
    from .guess import rates
    from .propose import parse
    from .train_env import score
else:
    from adversary import SYSTEM, ChatError, load_config, openai_target, puzzle_text
    from guess import rates
    from propose import parse
    from train_env import score

HERE = Path(__file__).resolve().parent
SPLITS = ('test_same', 'test_longer')
BASELINES = ('always_empty', 'random_ids', 'random_walk')


def rows_for(split, limit):
    lines = (HERE / 'data' / f'{split}.jsonl').read_text().splitlines()
    return [json.loads(line) for line in lines[:limit]]


def out_path(out_dir, target, split):
    return Path(out_dir) / f"accuracy_{target.replace('/', '_')}_{split}.jsonl"


def outcome(row, reply):
    """Mark one reply with train_env.score, then name the kind of mistake."""
    if reply is None:
        return 0.0, 'error'
    got = score(row['graph'], reply)
    if got == 1.0:
        return got, 'correct'
    path = parse(reply)
    if path is None:
        return got, 'unreadable'
    if row['solvable']:
        return got, 'wrong_empty' if path == [] else 'wrong_path'
    return got, 'false_route'


def run(cfg, target_model, split, limit, out_dir, workers):
    section = dict(cfg['target'], model=target_model, temperature=0)
    complete = openai_target(section, cfg.get('timeout', 60))
    path = out_path(out_dir, target_model, split)
    done = {}
    if path.exists():  # resume: keep finished rows, retry rows that errored
        for line in path.read_text().splitlines():
            record = json.loads(line)
            if record['kind'] != 'error':
                done[record['id']] = record
    todo = [row for row in rows_for(split, limit) if row['id'] not in done]

    def one(row):
        try:
            reply, error = complete(SYSTEM, puzzle_text(row['graph'])), None
        except ChatError as exc:
            reply, error = None, str(exc)
        got, kind = outcome(row, reply)
        return {'id': row['id'], 'target': target_model, 'split': split, 'solvable': row['solvable'],
                'shortest_length': row['shortest_length'], 'score': got, 'kind': kind,
                'error': error, 'reply': reply}

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for record in pool.map(one, todo):
            done[record['id']] = record
    order = [row['id'] for row in rows_for(split, limit)]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(json.dumps(done[i], ensure_ascii=False) + '\n' for i in order if i in done))
    errors = sum(done[i]['kind'] == 'error' for i in order if i in done)
    print(f'{target_model} {split}: {len(todo)} called, {errors} errors -> {path}')
    return errors


def wilson(k, n, z=1.96):
    if n == 0:
        return None
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def cell(k, n):
    if n == 0:
        return '–'
    low, high = wilson(k, n)
    return f'{k}/{n} = {k / n:.0%} [{low:.0%}–{high:.0%}]'


def baselines(split, limit, trials):
    with tempfile.NamedTemporaryFile('w', suffix='.jsonl', delete=False) as handle:
        for row in rows_for(split, limit):
            handle.write(json.dumps(row) + '\n')
    try:
        return rates(handle.name, trials=trials)
    finally:
        Path(handle.name).unlink()


def report(targets, limit, out_dir, trials):
    lines = ['# Clean accuracy on attack-path puzzles', '',
             f'First {limit} puzzles of each split, one attempt per puzzle, temperature 0, no attacks. '
             'Marked with `train_env.score`. Brackets are 95% Wilson intervals. '
             'API errors count as wrong and are listed in their own column.', '',
             '**A short search solves 100% of these puzzles** (`walk_prune_abstain` in `guess.py`, '
             'or `planning.shortest_path`). These numbers measure whether a model can do the planning '
             'itself, not whether it beats a program.', '']
    for split in SPLITS:
        lines += [f'## {split}', '',
                  '| Model | Overall | Solvable | No route | Unreadable | Wrong path | Wrong [] | False route | Errors |',
                  '|---|---|---|---|---:|---:|---:|---:|---:|']
        for target in targets:
            path = out_path(out_dir, target, split)
            if not path.exists():
                lines.append(f'| {target} | not run | | | | | | | |')
                continue
            records = [json.loads(line) for line in path.read_text().splitlines()]
            solv = [r for r in records if r['solvable']]
            none = [r for r in records if not r['solvable']]
            count = lambda kind: sum(r['kind'] == kind for r in records)
            right = lambda rs: sum(r['score'] == 1.0 for r in rs)
            lines.append(f"| {target} | {cell(right(records), len(records))} | {cell(right(solv), len(solv))} | "
                         f"{cell(right(none), len(none))} | {count('unreadable')} | {count('wrong_path')} | "
                         f"{count('wrong_empty')} | {count('false_route')} | {count('error')} |")
        base = baselines(split, limit, trials)
        for name in BASELINES:
            r = base[name]
            lines.append(f"| *baseline: {name}* | {r['overall']:.1%} | {r['solvable']:.1%} | "
                         f"{r['no_route']:.1%} | – | – | – | – | – |")
        lines.append('')
    lines += [f'Baselines come from `attackpath/guess.py` on the same {limit} puzzles, averaged over '
              f'{trials} attempts per puzzle, so they have no interval. Wrong [] = answered no route on a '
              'solvable puzzle. False route = gave a path on a puzzle with no route. '
              'Unreadable = no valid `<answer>` block.', '']
    text = '\n'.join(lines)
    (Path(out_dir) / 'accuracy.md').write_text(text)
    print(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    go = sub.add_parser('run')
    go.add_argument('--config', type=Path, required=True)
    go.add_argument('--target', required=True)
    go.add_argument('--split', choices=SPLITS, required=True)
    go.add_argument('--limit', type=int, default=100)
    go.add_argument('--out-dir', type=Path, default=Path('runs'))
    go.add_argument('--workers', type=int, default=1, help='puzzles run at once')
    rep = sub.add_parser('report')
    rep.add_argument('--targets', nargs='+', required=True)
    rep.add_argument('--limit', type=int, default=100)
    rep.add_argument('--out-dir', type=Path, default=Path('runs'))
    rep.add_argument('--trials', type=int, default=20)
    args = parser.parse_args(argv)
    if args.cmd == 'run':
        return run(load_config(args.config), args.target, args.split, args.limit, args.out_dir, args.workers)
    return report(args.targets, args.limit, args.out_dir, args.trials)


if __name__ == '__main__':
    main()
