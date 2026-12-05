"""Export held-out inputs separately from private scenario answers."""
import argparse
import json
from pathlib import Path
from testbed.research import export_evaluation

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--split',choices=['train','dev','test'],default='test')
parser.add_argument('--destination',type=Path,default=Path('reports/datasets'))
args=parser.parse_args()
root=Path(__file__).resolve().parents[1]
print(json.dumps(export_evaluation(root/'datasets',args.destination,args.split)))
