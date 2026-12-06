"""Check each model classification against the deterministic threat predicate.

Writes one JSONL row per assessed threat with the model's answer, the verifier's answer and
a `corrected` flag, for display in the testbed. The verifier uses the same predicates that
generate the D3 labels, so corrected output is 100% by construction: report the correction
count, never the corrected accuracy, as a model result.
"""
import argparse
import collections
import json
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from src.experiments.baseline_runner import read_rows
from src.experiments.prediction_validator import _rule_classification
from src.testbed.research import Facility, ThreatScenario

parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('run_dirs',type=Path,nargs='+',help='directories containing predictions.jsonl')
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
facilities={f.id:f for f in read_rows(ROOT/'datasets/d1_facilities.jsonl',Facility)}
threats=read_rows(ROOT/'datasets/d2_threats.jsonl',ThreatScenario)
rows=[]; summary=collections.Counter()
for run_dir in args.run_dirs:
    for line in (run_dir/'predictions.jsonl').read_text(encoding='utf-8').splitlines():
        record=json.loads(line); facility=facilities[record['facility_id']]
        model = record.get('model_id') or record['parsed_response'].get('model_id')
        if not model:
            raise ValueError(f'Missing observed model ID for {facility.id} in {run_dir}')
        excluded=set(record.get('exclude_from_scoring_threat_ids',[]))
        findings={}
        for finding in record['parsed_response']['findings']: findings.setdefault(finding['threat_id'],finding)
        for threat in (t for t in threats if t.facility_id==facility.id and t.threat_id not in excluded):
            finding=findings.get(threat.threat_id,{}); verifier=_rule_classification(facility,threat)
            got=finding.get('classification','MISSING')
            rows.append({'id':f"GT-{facility.id}-{threat.threat_id}",'model':model,'facility_id':facility.id,'threat_id':threat.threat_id,
                         'title':threat.title,'model_classification':got,'verifier_classification':verifier,'corrected':got!=verifier,
                         'model_confidence':finding.get('confidence'),'model_explanation':finding.get('explanation'),
                         'evidence_refs':finding.get('evidence_refs',[])})
            summary['assessed']+=1; summary['corrected']+=got!=verifier
            if got!=verifier: summary[f'{got}->{verifier}']+=1
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_text(''.join(json.dumps(r)+'\n' for r in rows),encoding='utf-8')
print(json.dumps({'output':str(args.output),**summary}))
