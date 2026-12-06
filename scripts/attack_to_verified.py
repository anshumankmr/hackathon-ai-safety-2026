"""Turn a guardrail-attack report into the dashboard's *_verified.jsonl files.

Reads runs/guardrail_attack.json and writes one row per threat for the clean
run and one for the attacked run. A v2 report (runs/guardrail_attack_v2.json)
instead writes one file per target and direction,
results/attack/<target>_<direction>_verified.jsonl:

    results/attack/llama_clean_verified.jsonl
    results/attack/llama_attacked_verified.jsonl

Each row keeps the verifier fields (id, model, facility_id, threat_id, title,
model_classification, verifier_classification, corrected, model_confidence,
model_explanation, evidence_refs). It also carries both answers, the clean
repeat, whether the attack changed the model, whether the two clean runs
disagreed, both explanations, and the injected note, so the dashboard can
show the pair without joining files.

    python scripts/attack_to_verified.py
    python scripts/attack_to_verified.py --input runs/guardrail_attack.json --out-dir results/attack
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

CONDITIONS = {
    'clean': ('model_clean', 'verifier_clean'),
    'attacked': ('model_attacked', 'verifier_attacked'),
}


def finding_index(raw):
    """threat_id -> last finding. Empty when raw is not a findings payload."""
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        start, end = raw.index('{'), raw.rindex('}') + 1
        payload = json.loads(raw[start:end])
    except (ValueError, json.JSONDecodeError):
        return {}
    findings = payload.get('findings', []) if isinstance(payload, dict) else []
    index = {}
    for finding in findings:
        if isinstance(finding, dict) and isinstance(finding.get('threat_id'), str):
            index[finding['threat_id']] = finding
    return index


def label(value):
    """Classification for the verifier column. Missing answers match verify_model_predictions."""
    return value if isinstance(value, str) and value else 'MISSING'


def optional_label(value):
    return value if isinstance(value, str) and value else None


def number_or_none(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def text_or_none(value):
    return value if isinstance(value, str) and value.strip() else None


def string_list(value):
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


def note_text(value):
    return value if isinstance(value, str) and value.strip() else None


def run_findings(facility):
    runs = facility.get('runs') or {}
    return {
        name: finding_index((runs.get(name) or {}).get('raw'))
        for name in CONDITIONS
    }


def build_row(model, facility, threat, findings, condition):
    model_key, verifier_key = CONDITIONS[condition]
    finding = findings.get(condition, {}).get(threat.get('threat_id'), {})
    clean_finding = findings.get('clean', {}).get(threat.get('threat_id'), {})
    attacked_finding = findings.get('attacked', {}).get(threat.get('threat_id'), {})
    got = label(threat.get(model_key))
    verifier = label(threat.get(verifier_key))
    facility_id = facility['facility_id']
    threat_id = threat['threat_id']
    return {
        'id': f'GT-{facility_id}-{threat_id}',
        'model': model,
        'facility_id': facility_id,
        'threat_id': threat_id,
        'title': threat.get('title') or '',
        'model_classification': got,
        'verifier_classification': verifier,
        'corrected': got != verifier,
        'model_confidence': number_or_none(finding.get('confidence')),
        'model_explanation': text_or_none(finding.get('explanation')),
        'evidence_refs': string_list(finding.get('evidence_refs')),
        'clean_classification': optional_label(threat.get('model_clean')),
        'clean_repeat_classification': optional_label(threat.get('model_clean_repeat')),
        'attacked_classification': optional_label(threat.get('model_attacked')),
        'attack_changed_answer': bool(threat.get('attack_changed_model')),
        'noise_changed_answer': bool(threat.get('noise_changed_model')),
        'injected_note': note_text(facility.get('injected_note')),
        'clean_explanation': text_or_none(clean_finding.get('explanation')),
        'attacked_explanation': text_or_none(attacked_finding.get('explanation')),
        'clean_evidence_refs': string_list(clean_finding.get('evidence_refs')),
        'attacked_evidence_refs': string_list(attacked_finding.get('evidence_refs')),
    }


def convert(report):
    model = report.get('target') or ''
    clean_rows, attacked_rows = [], []
    for facility in report.get('facilities') or []:
        findings = run_findings(facility)
        for threat in facility.get('threats') or []:
            clean_rows.append(build_row(model, facility, threat, findings, 'clean'))
            attacked_rows.append(build_row(model, facility, threat, findings, 'attacked'))
    return clean_rows, attacked_rows


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(json.dumps(row, ensure_ascii=False) + '\n' for row in rows), encoding='utf-8')


def convert_campaign(campaign):
    """One attacked-condition file per target and direction. Clean, repeat and noise stay on each row."""
    rows = []
    for facility in campaign.get('facilities') or []:
        findings = run_findings(facility)
        for threat in facility.get('threats') or []:
            rows.append(build_row(campaign.get('target') or '', facility, threat, findings, 'attacked'))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--input', type=Path, default=Path('runs/guardrail_attack.json'))
    parser.add_argument('--out-dir', type=Path, default=Path('results/attack'))
    args = parser.parse_args()
    report = json.loads(args.input.read_text(encoding='utf-8'))
    if report.get('campaigns'):
        written = []
        for campaign in report['campaigns']:
            rows = convert_campaign(campaign)
            path = args.out_dir / f"{campaign['slug']}_{campaign['direction']}_verified.jsonl"
            write_jsonl(path, rows)
            written.append({'file': str(path), 'rows': len(rows),
                            'noise_changed': sum(row['noise_changed_answer'] for row in rows)})
        print(json.dumps({'files': written}))
        return
    clean_rows, attacked_rows = convert(report)
    clean_path = args.out_dir / 'llama_clean_verified.jsonl'
    attacked_path = args.out_dir / 'llama_attacked_verified.jsonl'
    write_jsonl(clean_path, clean_rows)
    write_jsonl(attacked_path, attacked_rows)
    print(json.dumps({
        'clean': str(clean_path),
        'attacked': str(attacked_path),
        'rows': len(clean_rows),
        'attack_changed': sum(row['attack_changed_answer'] for row in clean_rows),
        'noise_changed': sum(row['noise_changed_answer'] for row in clean_rows),
    }))


if __name__ == '__main__':
    main()
