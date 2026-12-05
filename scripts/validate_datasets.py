"""Offline validation of typed records, hashes, mappings, splits and scenario labels."""
import json
from pathlib import Path
from testbed.research import validate_bundle

root=Path(__file__).resolve().parents[1]
data=validate_bundle(root/'datasets',check_repository=True)
print(json.dumps({'validated':True,'counts':{k:len(v) for k,v in data.items()}}))
