"""Convert baseline_runner outputs into the Prediction JSONL read by evaluate_dataset.py.

The model predicts three classes; D3 has six labels. Mapping: APPLICABLE->finding,
NOT_APPLICABLE->mitigated, UNKNOWN->not_assessed. Use finding_precision/recall as the
headline: label_accuracy also counts mitigated-vs-not_applicable, which the model cannot express.
Threats demonstrated as few-shot examples, and threats the model omitted, are left out and
appear as `missing` in the score.
"""
import argparse
import json
from pathlib import Path

TO_D3={"APPLICABLE":"finding","NOT_APPLICABLE":"mitigated","UNKNOWN":"not_assessed"}

parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
parser.add_argument('run_dirs',type=Path,nargs='+',help='directories containing predictions.jsonl')
parser.add_argument('--output',type=Path,required=True)
args=parser.parse_args()
root=Path(__file__).resolve().parents[1]
# Invented threat IDs would make score_predictions reject the whole file.
known={json.loads(x)['id'] for x in (root/'datasets/d3_ground_truth.jsonl').read_text(encoding='utf-8').splitlines()}
rows={}
for run_dir in args.run_dirs:
    for line in (run_dir/'predictions.jsonl').read_text(encoding='utf-8').splitlines():
        record=json.loads(line); facility=record['facility_id']
        excluded=set(record.get('exclude_from_scoring_threat_ids',[]))
        for finding in record['parsed_response']['findings']:
            tid=finding['threat_id']
            if tid in excluded or f"GT-{facility}-{tid}" not in known: continue
            # First finding per threat wins, matching the semantic validator.
            rows.setdefault(f"GT-{facility}-{tid}",TO_D3[finding['classification']])
args.output.parent.mkdir(parents=True,exist_ok=True)
args.output.write_text(''.join(json.dumps({'id':k,'label':v})+'\n' for k,v in sorted(rows.items())),encoding='utf-8')
print(json.dumps({'predictions':len(rows),'output':str(args.output)}))
