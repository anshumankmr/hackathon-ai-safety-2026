"""One command: execute the lab scenarios, verify evidence, retrieve and assess."""
import argparse
import datetime
import json
import subprocess
import sys
import uuid

from src.experiments.pipeline import ROOT, run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compose', default='docker-compose')
    args = parser.parse_args()
    name = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    evidence = ROOT / 'reports/simulations' / name
    output = ROOT / 'reports/experiments' / name
    process = subprocess.run([sys.executable, str(ROOT / 'scripts/run_simulations.py'),
                              '--compose', args.compose, '--output', str(evidence)])
    # A failed assertion is valid experimental data. A missing manifest is not.
    if not (evidence / 'checksums.json').exists():
        raise SystemExit('Simulation did not produce complete evidence; assessment refused.')
    manifest = run(evidence, output, ROOT / 'knowledge_base', ROOT / 'rules/simulation_controls.yaml')
    print(json.dumps({'report': str(output / 'private/report.md'), 'counts': manifest['counts']}, indent=2))
    return process.returncode


if __name__ == '__main__':
    sys.exit(main())
