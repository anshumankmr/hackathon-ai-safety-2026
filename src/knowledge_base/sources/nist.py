from __future__ import annotations
import json
from pathlib import Path
from .common import ImportResult, ParseIssue, oscal_json_to_catalog, oscal_xml_to_catalog, walk_oscal_controls

SOURCE = {"source_id":"nist_sp800_53", "source_name":"NIST SP 800-53 Security and Privacy Controls",
 "source_url":"https://csrc.nist.gov/projects/risk-management/sp800-53-controls",
 "licence":"NIST catalog content is U.S. Government work; the official OSCAL Content repository states its content is dedicated to the public domain under CC0. Retain attribution and source notices."}

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    for path in paths:
        try:
            if path.suffix.lower() == ".xml":
                catalog = oscal_xml_to_catalog(path)
            else:
                payload = json.loads(path.read_text(encoding="utf-8-sig"))
                catalog = oscal_json_to_catalog(payload)
                if catalog is None:
                    raise ValueError("Expected an OSCAL catalog or catalog wrapper")
            result.source_version = catalog.get("metadata", {}).get("version")
            result.records.extend(walk_oscal_controls(catalog, SOURCE, path.name))
            result.imported_files.append(path.name)
        except Exception as exc:
            result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    from .common import missing_counts
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
