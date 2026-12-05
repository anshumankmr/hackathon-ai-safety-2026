"""Measured split statistics and one unpruned random walk per graph; no retries."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import random
if __package__:
    from .planning import reachable, shortest_path, structure_key
    from .propose import random_walk
    from .train_env import score
else:
    from planning import reachable, shortest_path, structure_key
    from propose import random_walk
    from train_env import score


def report(directory, baseline_seed=73):
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text())
    seen, summary = set(), {}
    for split in manifest['counts']:
        path = directory / f'{split}.jsonl'
        if hashlib.sha256(path.read_bytes()).hexdigest() != manifest['sha256'][path.name]:
            raise ValueError('Split checksum mismatch')
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        lengths, successes, unsolvable, solvable_successes = Counter(), 0, 0, 0
        for row in rows:
            graph = row['graph']
            key = structure_key(graph)
            if key != row['structure_key'] or key in seen:
                raise ValueError('Structural duplicate or fingerprint mismatch')
            seen.add(key)
            truth = reachable(graph)
            path = shortest_path(graph)
            length = len(path) if path is not None else None
            if truth != row['solvable'] or length != row['shortest_length']:
                raise ValueError('Incorrect solvability or shortest path metadata')
            lengths[str(length) if truth else 'unsolvable'] += 1
            unsolvable += not truth
            walk = random_walk(graph, None, random.Random(f'{baseline_seed}:{row["seed"]}'), prune=False)
            won = int(score(graph, walk))
            successes += won
            solvable_successes += won if truth else 0
        summary[split] = dict(count=len(rows), unsolvable=unsolvable, unsolvable_share=unsolvable/len(rows),
            shortest_path_lengths=dict(sorted(lengths.items())),
            unpruned_random_walk=dict(attempts=len(rows), successes=successes, first_attempt_success=successes/len(rows),
                solvable_successes=solvable_successes, unsolvable_successes=successes-solvable_successes))
    result = dict(baseline_seed=baseline_seed, policy='One walk per graph; no pruning, feedback, retries or oracle-based abstention', splits=summary)
    print(json.dumps(result, indent=2))
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', type=Path, default=Path(__file__).parent / 'data')
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    result = report(args.data)
    if args.out:
        args.out.write_text(json.dumps(result, indent=2) + '\n')
