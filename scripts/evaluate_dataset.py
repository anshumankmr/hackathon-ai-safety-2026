"""Score externally supplied predictions; does not run an LLM or attacker."""
import argparse
import json
from pathlib import Path
from testbed.research import Prediction, read_jsonl, score_predictions, validate_bundle

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('predictions',type=Path)
parser.add_argument('--split',choices=['train','dev','test'],default='test')
args=parser.parse_args()
root=Path(__file__).resolve().parents[1]
data=validate_bundle(root/'datasets')
expected=[x for x in data['d3_ground_truth'] if x.split==args.split]
print(json.dumps(score_predictions(expected,read_jsonl(args.predictions,Prediction)),indent=2))
