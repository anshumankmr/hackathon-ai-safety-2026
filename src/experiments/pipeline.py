"""Evidence-first threat modelling and evaluation over a captured local experiment."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib

import yaml

from src.data.models import EvidenceReference, ThreatFinding
from src.evaluation.scoring import evaluate
from src.retrieval.local import LocalIndex
from src.verifier.evidence import rows, verify_run

ROOT = pathlib.Path(__file__).resolve().parents[2]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def jsonl(path, records):
    path.write_text(''.join(json.dumps(record, sort_keys=True) + '\n' for record in records))


def load_rules(path, index):
    payload = yaml.safe_load(path.read_text())
    rules = {}
    for rule in payload['rules']:
        name = rule['scenario_function']
        if name in rules or rule['passed_label'] not in {'control_observed', 'known_limitation'}:
            raise ValueError('Duplicate or invalid rule')
        index.exact(rule['source_id'], rule['reference_id'])
        rules[name] = rule
    return rules


def assess(phases, rule):
    if not rule:
        return 'not_assessed'
    if any(row['outcome'] == 'failed' for row in phases):
        return 'investigation_required'
    if {row['phase']: row['outcome'] for row in phases} != dict(setup='passed', call='passed', teardown='passed'):
        return 'not_assessed'
    return rule['passed_label']


def run(run_dir, output, kb_root, rules_path, predictions=None):
    scenarios, results, observations = verify_run(run_dir)
    index = LocalIndex(kb_root)
    rules = load_rules(rules_path, index)
    # Refuse to overwrite a previous experiment or its reviewed answers.
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    private = output / 'private'
    private.mkdir(mode=0o700)
    scenario_inputs, reference, findings = [], [], []
    run_summary = json.loads((run_dir / 'summary.json').read_text())
    for scenario in scenarios:
        sid = scenario['scenario_id']
        function = sid.rsplit('::', 1)[-1].split('[', 1)[0]
        rule = rules.get(function)
        phases = [r for r in results if r['scenario_id'] == sid]
        evidence = [dict(line=i, **row) for i, row in enumerate(observations, 1) if row['scenario_id'] == sid]
        label = assess(phases, rule)
        query = rule['title'] if rule else function.replace('_', ' ')
        control = index.exact(rule['source_id'], rule['reference_id']) if rule else None
        context = index.search(query)
        adversaries = index.search(query, limit=3, categories={'adversary_group', 'campaign', 'case_study'})
        scenario_inputs.append(dict(scenario_id=sid, facility_id=run_summary['run_id'],
            scenario=query, observations=evidence, source_context=context,
            adversary_context=adversaries,
            adversary_context_scope='Retrieval candidates only; no actor attribution or verified technique relationship'))
        reference.append(dict(scenario_id=sid, label=label, basis='Executed assertion outcomes plus versioned analyst rule',
                              review_status='not_expert_adjudicated'))
        finding = ThreatFinding(title=query, threat_id=None, target_asset_id='local-fakews-testbed',
            applicability='executed' if phases else 'unknown', unknown=label == 'not_assessed',
            evidence=[EvidenceReference(source='simulation', locator=f'observations.jsonl:{row["line"]}') for row in evidence],
            metadata=dict(scenario_id=sid, label=label, control_reference=control,
                          mapping_rationale=rule['rationale'] if rule else 'No rule mapping',
                          recommendation=rule['recommendation'] if rule else None,
                          assertion_evidence=[i for i, r in enumerate(results, 1) if r['scenario_id'] == sid],
                          assessment_scope='Only the exercised behavior; no full control or compliance conclusion'))
        findings.append(finding.model_dump())
    jsonl(output / 'evaluation_inputs.jsonl', scenario_inputs)
    jsonl(private / 'reference_outcomes.jsonl', reference)
    os.chmod(private / 'reference_outcomes.jsonl', 0o600)
    jsonl(private / 'assessments.jsonl', findings)
    os.chmod(private / 'assessments.jsonl', 0o600)
    write(output / 'facility.json', dict(facility_id=run_summary['run_id'],
        before=json.loads((run_dir / 'd1_runtime_before.json').read_text()),
        after=json.loads((run_dir / 'd1_runtime_after.json').read_text()),
        origin='Docker runtime inspection', unknown=['physical security', 'personnel', 'host isolation assurance']))
    metrics = evaluate(reference, rows(predictions)) if predictions else {
        'status': 'not_evaluated', 'reason': 'No independently supplied predictions; no accuracy score claimed'}
    write(output / 'evaluation.json', metrics)
    counts = {label: sum(r['label'] == label for r in reference) for label in sorted({r['label'] for r in reference})}
    manifest = dict(schema_version='1.0.0', created_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        run_id=run_summary['run_id'], input_run=str(run_dir.resolve()),
        run_manifest_sha256=digest(run_dir / 'checksums.json'), rules_sha256=digest(rules_path),
        source_files={str(p.relative_to(kb_root)): digest(p) for p in index.files},
        code_hashes={str(p.relative_to(ROOT)): digest(p) for folder in ('experiments', 'evaluation', 'retrieval', 'verifier')
                     for p in sorted((ROOT / 'src' / folder).glob('*.py'))},
        predictions_sha256=digest(predictions) if predictions else None,
        counts=counts, scenarios=len(scenarios), source_records=len(index.records),
        split_policy='One measured facility/run; no train/test independence or generalization claim',
        limitations=['Analyst mappings require review; source ID existence does not prove semantic coverage',
                     'Lexical retrieval is a deterministic baseline, not an LLM or trained threat detector',
                     'Private answers are separate files, not a security boundary for the same host user',
                     'No physical, personnel, PQ cryptography or nation-state capability simulation'])
    write(output / 'manifest.json', manifest)
    report = ['# Measured threat-modelling run', '', f'Run: `{run_summary["run_id"]}`', '',
        f'{len(scenarios)} executed scenarios; {len(index.records)} imported source records.', '',
        '| Assessment | Count |', '|---|---:|', *[f'| {k} | {v} |' for k,v in counts.items()], '',
        'These labels describe tested behavior, not complete security-control compliance.', '',
        '## Findings requiring attention', '']
    for finding in findings:
        if finding['metadata']['label'] != 'control_observed':
            report.append(f'- **{finding["title"]}**: {finding["metadata"]["label"]}. {finding["metadata"]["recommendation"] or "Review unmapped evidence."}')
    report += ['', '## Evaluation', '', json.dumps(metrics), '',
        'Retrieval candidates are not confirmed adversary attribution. No independent model predictions means no model accuracy claim.',
        'See private/assessments.jsonl for source citations and exact observation/result line references.']
    (private / 'report.md').write_text('\n'.join(report) + '\n')
    write(output / 'checksums.json', {str(p.relative_to(output)): digest(p) for p in sorted(output.rglob('*')) if p.is_file()})
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, required=True)
    parser.add_argument('--knowledge-base', type=pathlib.Path, default=ROOT / 'knowledge_base')
    parser.add_argument('--rules', type=pathlib.Path, default=ROOT / 'rules/simulation_controls.yaml')
    parser.add_argument('--predictions', type=pathlib.Path)
    args = parser.parse_args()
    result = run(args.run, args.output, args.knowledge_base, args.rules, args.predictions)
    print(json.dumps({'output': str(args.output), 'scenarios': result['scenarios'], 'counts': result['counts']}, indent=2))


if __name__ == '__main__':
    main()
