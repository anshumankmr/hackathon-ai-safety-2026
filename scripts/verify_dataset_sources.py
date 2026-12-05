"""Optional online provenance check; no upstream document text is stored or printed."""
import hashlib
import json
from pathlib import Path
from urllib.parse import urlparse
import httpx
import yaml
from testbed.research import validate_bundle

root=Path(__file__).resolve().parents[1]
validate_bundle(root/'datasets')
registry=json.loads((root/'datasets/source_registry.json').read_text())
for source in registry['sources']:
    url=source['snapshot_url']
    if not url:
        print(f"{source['id']}: manual document review recorded; no automated snapshot hash")
        continue
    parsed=urlparse(url)
    if parsed.scheme!='https' or parsed.hostname not in {'standard.sl5.org','raw.githubusercontent.com'}:
        raise SystemExit('Unsupported source host; review source changes before fetching')
    response=httpx.get(url,timeout=90,follow_redirects=False)
    response.raise_for_status()
    if len(response.content)>64*1024*1024:
        raise SystemExit('Source artifact exceeds size limit')
    value=yaml.safe_load(response.text) if source['digest_format'].startswith('yaml-') else response.json()
    canonical=json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,default=str).encode()
    if hashlib.sha256(canonical).hexdigest()!=source['snapshot_sha256']:
        raise SystemExit(f"{source['id']}: upstream snapshot changed; review instead of silently updating labels")
    print(f"{source['id']}: verified pinned snapshot ({source['version']})")
