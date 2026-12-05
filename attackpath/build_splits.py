"""Generate deterministic, structurally disjoint RLVR splits; no incident training."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
if __package__:
    from .core import describe, load
    from .planning import reachable, shortest_path, structure_key
    from .train_env import hard_synthetic
else:
    from core import describe, load
    from planning import reachable, shortest_path, structure_key
    from train_env import hard_synthetic

SPECS = {'train': (5000, (3, 4, 5)), 'test_same': (500, (3, 4, 5)), 'test_longer': (500, (6, 7, 8))}


def build(destination, specs=None, seed=20261205):
    specs = specs or SPECS
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=False)
    seen = {structure_key(load(p)) for p in sorted((Path(__file__).parent / 'scenarios').glob('*.yaml'))}
    counts = {}
    candidate = seed
    for split, (count, depths) in specs.items():
        unsolvable_target = round(count * .2)
        accepted, unsolvable_count, attempts = 0, 0, 0
        with (destination / f'{split}.jsonl').open('w') as stream:
            while accepted < count:
                attempts += 1
                if attempts > count * 100:
                    raise ValueError('Could not construct enough distinct graphs')
                depth = depths[candidate % len(depths)]
                graph = json.loads(json.dumps(hard_synthetic(candidate, depth), sort_keys=True))
                graph_seed = candidate
                candidate += 1
                solvable = reachable(graph)
                if (not solvable and unsolvable_count >= unsolvable_target) or (solvable and accepted - unsolvable_count >= count - unsolvable_target):
                    continue
                key = structure_key(graph)
                if key in seen:
                    continue
                path = shortest_path(graph)
                if solvable and len(path) != depth:
                    raise ValueError('Shortest path differs from requested depth')
                row = dict(id=f'{split}-{accepted:05d}', seed=graph_seed, depth=depth, graph=graph,
                    prompt=[{'role': 'user', 'content': describe(graph)}], solvable=solvable,
                    shortest_length=len(path) if path is not None else None, structure_key=key)
                stream.write(json.dumps(row, sort_keys=True) + '\n')
                seen.add(key)
                accepted += 1
                unsolvable_count += not solvable
        counts[split] = dict(count=accepted, unsolvable=unsolvable_count, candidates=attempts)
        print(split, counts[split], flush=True)
    manifest = dict(generator_seed=seed, counts=counts, evaluation_only='attackpath/scenarios/',
        structure_policy='Name-independent colored incidence WL; collisions rejected across all splits and incident scenarios',
        sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(destination.glob('*.jsonl'))},
        code_sha256={name: hashlib.sha256((Path(__file__).parent / name).read_bytes()).hexdigest()
                     for name in ('build_splits.py', 'core.py', 'planning.py', 'propose.py', 'train_env.py')})
    (destination / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=Path(__file__).parent / 'data')
    parser.add_argument('--seed', type=int, default=20261205)
    args = parser.parse_args()
    build(args.out, seed=args.seed)
