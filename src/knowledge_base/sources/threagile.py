from __future__ import annotations
from pathlib import Path
import re
import yaml
from .common import ImportResult, ParseIssue, record, missing_counts

SOURCE = {"source_id":"threagile", "source_name":"Threagile Threat Modeling Toolkit", "source_url":"https://threagile.io/",
 "licence":"Threagile toolkit is distributed under the MIT License; verify that separately imported documents and example models retain applicable notices."}

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            if path.suffix.lower() in {".yaml", ".yml"}:
                payload = yaml.safe_load(text) or {}
                if not isinstance(payload, dict): raise ValueError("Expected a Threagile YAML mapping")
                # Preserve model-native category keys when present; never derive security IDs.
                cats = payload.get("risk_categories", {})
                count = 0
                if isinstance(cats, dict):
                    for key, value in cats.items():
                        obj = value if isinstance(value, dict) else {"value": value}
                        result.records.append(record(SOURCE, {key:obj}, reference_id=str(key),
                            title=obj.get("title") or obj.get("name"), category="risk_category",
                            description=obj.get("description") or obj.get("justification"), source_file=path.name)); count += 1
                result.notes.append(f"{path.name}: extracted {count} source-native risk_categories; architecture model fields are not treated as threat references")
            elif path.suffix.lower() in {".md", ".markdown", ".html", ".htm"}:
                headings = []
                for line in text.splitlines():
                    m = re.match(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$", line)
                    if m: headings.append((len(m.group(1)), m.group(2)))
                for idx,(level,title) in enumerate(headings):
                    result.records.append(record(SOURCE, {"level":level,"title":title},
                        title=title, category="threat_modeling_concept", source_file=path.name))
            else: raise ValueError("Supported inputs: Threagile YAML models, Markdown, or HTML docs")
            result.imported_files.append(path.name)
        except Exception as exc: result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
