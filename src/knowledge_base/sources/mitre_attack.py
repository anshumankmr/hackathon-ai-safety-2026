from __future__ import annotations
import json
from pathlib import Path
from typing import Any
from .common import ImportResult, ParseIssue, record, missing_counts

SOURCE = {"source_id":"mitre_attack", "source_name":"MITRE ATT&CK Enterprise",
 "source_url":"https://attack.mitre.org/", "licence":"MITRE grants use for research, development, and commercial purposes; reproduce its required copyright designation and license notice (https://attack.mitre.org/resources/terms-of-use/)."}
RELEVANT = {"attack-pattern":"technique", "x-mitre-tactic":"tactic", "course-of-action":"mitigation",
            "intrusion-set":"adversary_group", "campaign":"campaign", "malware":"malware", "tool":"tool"}

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    for path in paths:
        try:
            bundle = json.loads(path.read_text(encoding="utf-8-sig"))
            objects = bundle.get("objects")
            if not isinstance(objects, list): raise ValueError("Expected a STIX bundle with an objects array")
            version = next((obj.get("x_mitre_version") for obj in objects if obj.get("type") == "x-mitre-collection"), None)
            for obj in objects:
                typ = obj.get("type")
                if typ not in RELEVANT: continue
                ext = next((ref for ref in obj.get("external_references", []) if ref.get("source_name") == "mitre-attack"), {})
                description = obj.get("description") or obj.get("definition", {}).get("statement")
                rid = ext.get("external_id")
                result.records.append(record(SOURCE, obj, source_version=version,
                    section_id=obj.get("x_mitre_shortname") if typ == "x-mitre-tactic" else None,
                    reference_id=rid, title=obj.get("name"), category=RELEVANT[typ],
                    description=description, source_file=path.name))
            result.source_version = version
            result.imported_files.append(path.name)
        except Exception as exc:
            result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
