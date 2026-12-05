from __future__ import annotations
import json
from pathlib import Path
import yaml
from .common import ImportResult, ParseIssue, record, missing_counts

SOURCE = {"source_id":"mitre_atlas", "source_name":"MITRE ATLAS", "source_url":"https://atlas.mitre.org/",
 "licence":"MITRE ATLAS data repository is licensed under Apache License 2.0; preserve its copyright and license notices (https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE)."}
RELEVANT = {"attack-pattern":"technique", "x-mitre-tactic":"tactic", "course-of-action":"mitigation",
            "intrusion-set":"adversary_entity", "malware":"software", "tool":"software"}

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    for path in paths:
        try:
            if path.suffix.lower() in {".yaml", ".yml"}:
                payload = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
                if not isinstance(payload, dict) or not isinstance(payload.get("collection"), dict):
                    raise ValueError("Expected an ATLAS v6 YAML export with collection metadata")
                version = payload["collection"].get("version")
                category_names = {
                    "tactics": "tactic", "techniques": "technique",
                    "mitigations": "mitigation", "case-studies": "case_study",
                    "entities": "entity", "software": "software",
                }
                for group, category in category_names.items():
                    objects = payload.get(group, {})
                    if not isinstance(objects, dict):
                        continue
                    for native_id, obj in objects.items():
                        if not isinstance(obj, dict):
                            continue
                        result.records.append(record(SOURCE, obj, source_version=version,
                            reference_id=obj.get("id") or native_id, title=obj.get("name"),
                            category=category, description=obj.get("description"), source_file=path.name))
                result.source_version = version
                result.imported_files.append(path.name)
                continue
            payload = json.loads(path.read_text(encoding="utf-8-sig"))
            objects = payload.get("objects")
            if not isinstance(objects, list): raise ValueError("Expected a STIX bundle with an objects array")
            version = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None)
            for obj in objects:
                typ = obj.get("type")
                # ATLAS technique/tactic IDs are kept exactly as published in external references.
                if typ not in RELEVANT and not str(typ or "").startswith("x-mitre-"): continue
                ext = next((r for r in obj.get("external_references", []) if r.get("source_name") in {"mitre-atlas", "mitre-atlas-attack"}), {})
                category = RELEVANT.get(typ, typ.removeprefix("x-mitre-"))
                result.records.append(record(SOURCE, obj, source_version=version,
                    reference_id=ext.get("external_id"), title=obj.get("name"), category=category,
                    description=obj.get("description"), source_file=path.name))
            result.source_version = version
            result.imported_files.append(path.name)
        except Exception as exc:
            result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
