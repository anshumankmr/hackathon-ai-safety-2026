"""How often do cheap random strategies solve a split? python -m attackpath.guess"""
import argparse
import json
from pathlib import Path
import random
if __package__:
    from .core import needed
    from .propose import random_walk
    from .train_env import score
else:
    from core import needed
    from propose import random_walk
    from train_env import score


def random_ids(sc, rng):
    """Blind guess: 0-8 distinct action ids; length 0 is the answer []."""
    ids = [a['id'] for a in sc['actions']]
    return rng.sample(ids, min(rng.randint(0, 8), len(ids)))


def walk(sc, rng):
    """Random legal moves until the goal or stuck; submit every move made."""
    return random_walk(sc, None, rng, prune=False)


def walk_prune(sc, rng):
    """Not really guessing: walk, drop unused steps, answer [] if the goal was never reached."""
    path = walk(sc, rng)
    facts = set(sc['start'])
    acts = {a['id']: a for a in sc['actions']}
    for step in path:
        facts.update(acts[step]['gives'])
    return needed(sc, path) if sc['goal'] in facts else []


STRATEGIES = {'always_empty': lambda sc, rng: [], 'random_ids': random_ids,
              'random_walk': walk, 'walk_prune_abstain': walk_prune}


def rates(path, trials=20, seed=73):
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    out = {}
    for name, strategy in STRATEGIES.items():
        rng = random.Random(f'{seed}:{name}')
        wins = {True: 0, False: 0}
        totals = {True: 0, False: 0}
        for row in rows:
            for _ in range(trials):
                wins[row['solvable']] += int(score(row['graph'], strategy(row['graph'], rng)))
                totals[row['solvable']] += 1
        out[name] = dict(overall=sum(wins.values()) / sum(totals.values()),
                         solvable=wins[True] / totals[True] if totals[True] else None,
                         no_route=wins[False] / totals[False] if totals[False] else None)
    return out


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=Path(__file__).parent / 'data' / 'test_same.jsonl')
    parser.add_argument('--trials', type=int, default=20)
    args = parser.parse_args()
    print(f'{args.data.name}: {args.trials} attempts per puzzle')
    for name, r in rates(args.data, args.trials).items():
        print(f"  {name:20s} overall {r['overall']:7.2%}   solvable {r['solvable']:7.2%}   no route {r['no_route']:7.2%}")
