"""Validate captured experiments before interpreting observations."""
import hashlib
import json
import pathlib


def rows(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines() if line.strip()]


def verify_run(directory):
    root = pathlib.Path(directory)
    checksums = json.loads((root / 'checksums.json').read_text())
    required = {'summary.json', 'd1_runtime_before.json', 'd1_runtime_after.json',
                'd2_executed_scenarios.jsonl', 'd3_observed_results.jsonl',
                'observations.jsonl', 'implementation_hashes.json'}
    if not required <= checksums.keys():
        raise ValueError('Incomplete evidence manifest')
    for name, expected in checksums.items():
        if pathlib.Path(name).name != name:
            raise ValueError('Evidence manifest path escapes run directory')
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f'Evidence hash mismatch: {name}')
    scenarios = rows(root / 'd2_executed_scenarios.jsonl')
    ids = [r['scenario_id'] for r in scenarios]
    if not ids or len(ids) != len(set(ids)):
        raise ValueError('Missing or duplicate scenarios')
    results = rows(root / 'd3_observed_results.jsonl')
    seen = set()
    for row in results:
        key = (row['scenario_id'], row['phase'])
        if row['scenario_id'] not in ids or key in seen:
            raise ValueError('Unknown scenario or duplicate result phase')
        if row['phase'] not in {'setup', 'call', 'teardown'} or row['outcome'] not in {'passed', 'failed', 'skipped'}:
            raise ValueError('Invalid result phase/outcome')
        seen.add(key)
    for scenario in ids:
        phases = {r['phase']: r['outcome'] for r in results if r['scenario_id'] == scenario}
        if 'setup' not in phases or 'teardown' not in phases:
            raise ValueError(f'Incomplete lifecycle: {scenario}')
        if phases['setup'] == 'passed' and 'call' not in phases:
            raise ValueError(f'Missing execution outcome: {scenario}')
    observations = rows(root / 'observations.jsonl')
    if any(r['scenario_id'] not in {*ids, 'session'} for r in observations):
        raise ValueError('Observation references unknown scenario')
    return scenarios, results, observations
