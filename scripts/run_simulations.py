"""Collect measured evidence from the running local FakeWS lab, without resets."""
import argparse
import datetime
import hashlib
import json
import pathlib
import subprocess
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]


def call(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, **kwargs)


def snapshot(compose):
    ids = call([compose, 'ps', '-q'], capture_output=True).stdout.split()
    if not ids:
        raise RuntimeError('No running testbed containers; start the lab first.')
    containers = json.loads(call(['docker', 'inspect', *ids], capture_output=True).stdout)
    return [dict(service=c['Config']['Labels'].get('com.docker.compose.service'),
                 image_id=c['Image'], state=c['State']['Status'],
                 health=c['State'].get('Health', {}).get('Status'),
                 ports=c['HostConfig']['PortBindings'],
                 networks=sorted(c['NetworkSettings']['Networks']),
                 memory_limit=c['HostConfig']['Memory'],
                 cap_drop=c['HostConfig']['CapDrop'],
                 security_options=c['HostConfig']['SecurityOpt']) for c in containers]


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', default='docker-compose')
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    run_id = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    out = args.output.resolve() if args.output else ROOT / 'reports' / 'simulations' / run_id
    out.mkdir(parents=True, mode=0o700)
    name = 'fakews-simulation-' + uuid.uuid4().hex[:12]
    write(out / 'd1_runtime_before.json', snapshot(args.compose))
    sources = [ROOT / 'compose.yaml', *sorted((ROOT / 'tests/integration').glob('*.py')),
               ROOT / 'simulations/capture.py', pathlib.Path(__file__)]
    write(out / 'implementation_hashes.json', {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources})
    print(f'Running local security scenarios; evidence: {out}', flush=True)
    try:
        with (out / 'execution.log').open('w') as log:
            result = subprocess.run([args.compose, '--profile', 'test', 'run', '--no-deps',
                '--name', name, '-T', '-v', f'{ROOT / "simulations"}:/simulation:ro',
                '-v', f'{ROOT / "tests/integration"}:/scenarios:ro', 'test-runner',
                'python', '/simulation/capture.py'], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        # /tmp is a tmpfs and disappears on container exit. Stream only allowlisted
        # evidence through stdout instead of adding a writable host bind mount.
        allowed = {'d2_executed_scenarios.jsonl', 'd3_observed_results.jsonl',
                   'observations.jsonl', 'audit_evidence.jsonl'}
        for line in (out / 'execution.log').read_text().splitlines():
            if '__FAKEWS_EVIDENCE__' not in line:
                continue
            item = json.loads(line.split('__FAKEWS_EVIDENCE__', 1)[1])
            if item['file'] not in allowed:
                raise ValueError('Unexpected evidence filename')
            with (out / item['file']).open('a') as stream:
                stream.write(json.dumps(item['record'], sort_keys=True) + '\n')
    finally:
        subprocess.run(['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    write(out / 'd1_runtime_after.json', snapshot(args.compose))
    rows = [json.loads(line) for line in (out / 'd3_observed_results.jsonl').read_text().splitlines()]
    counts = {}
    for row in rows:
        if row['phase'] == 'call' or row['outcome'] != 'passed':
            key = row['phase'] + ':' + row['outcome']
            counts[key] = counts.get(key, 0) + 1
    observations = [json.loads(line) for line in (out / 'observations.jsonl').read_text().splitlines()]
    correlations = {r['correlation_id'] for r in observations if r.get('correlation_id')}
    audit_path = out / 'audit_evidence.jsonl'
    audits = [json.loads(line) for line in audit_path.read_text().splitlines()] if audit_path.exists() else []
    matched = [r for r in audits if r['record'].get('correlation_id') in correlations]
    write(out / 'correlated_audit_evidence.json', matched)
    summary = dict(run_id=run_id, exit_code=result.returncode, results=counts,
                   observations=len(observations), correlated_audit_rows=len(matched),
                   limitations=['Local lab only; not full SL5 or production certification',
                   'Audit retrieval includes prior events; correlated subset links to this run',
                   'Passing assertions do not establish attack detection or alert delivery',
                   'Offline access tokens remain usable until expiry after session logout',
                   'Tests create a training model, backup object and invalid newer object version; these remain as lab artifacts',
                   'Temporary identity users/clients are deleted by scenario cleanup',
                   'D4 is source intelligence, not generated by a simulation'])
    write(out / 'summary.json', summary)
    write(out / 'checksums.json', {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(out.iterdir()) if p.is_file()})
    print(json.dumps(summary, indent=2))
    print(f'Evidence saved: {out}')
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
