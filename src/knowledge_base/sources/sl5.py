from __future__ import annotations
from html.parser import HTMLParser
from pathlib import Path
import json
import re
from .common import ImportResult, ParseIssue, record, missing_counts, oscal_json_to_catalog, walk_oscal_controls

SOURCE = {"source_id":"sl5", "source_name":"Security Level 5 Standard", "source_url":"https://standard.sl5.org/",
 "licence":"SL5-authored prose/figures and OSCAL selections: CC BY 4.0; imported NIST material retains its own terms (see https://standard.sl5.org/license)."}

class Headings(HTMLParser):
    def __init__(self): super().__init__(); self.active = False; self.tag = ""; self.attrs = {}; self.parts = []; self.items = []
    def handle_starttag(self, tag, attrs):
        if re.fullmatch(r"h[1-6]", tag): self.active, self.tag, self.attrs, self.parts = True, tag, dict(attrs), []
    def handle_data(self, data):
        if self.active: self.parts.append(data)
    def handle_endtag(self, tag):
        if self.active and tag == self.tag:
            self.items.append((self.attrs.get("id"), " ".join("".join(self.parts).split())))
            self.active = False

def ingest(paths: list[Path]) -> ImportResult:
    result = ImportResult(**SOURCE, status="imported")
    has_profile = False
    for candidate in paths:
        if candidate.suffix.lower() == ".json":
            try:
                has_profile = has_profile or isinstance(json.loads(candidate.read_text(encoding="utf-8-sig")).get("profile"), dict)
            except Exception:
                continue
    resolved_controls = {}
    for candidate in paths:
        if candidate.suffix.lower() not in {".json", ".xml"}:
            continue
        try:
            if candidate.suffix.lower() == ".xml":
                catalog = oscal_xml_to_catalog(candidate)
            else:
                catalog = oscal_json_to_catalog(json.loads(candidate.read_text(encoding="utf-8-sig")))
            if catalog is not None:
                for control in walk_oscal_controls(catalog, SOURCE, candidate.name):
                    if control.reference_id:
                        resolved_controls[control.reference_id.casefold()] = control
        except Exception:
            # The normal per-file pass below reports malformed catalogs.
            pass
    for path in paths:
        try:
            if path.suffix.lower() in {".json", ".xml"}:
                if path.suffix.lower() == ".xml":
                    from .common import oscal_xml_to_catalog
                    catalog = oscal_xml_to_catalog(path)
                else:
                    catalog = oscal_json_to_catalog(json.loads(path.read_text(encoding="utf-8-sig")))
                if catalog is not None:
                    if not has_profile:
                        result.records.extend(walk_oscal_controls(catalog, SOURCE, path.name))
                elif path.suffix.lower() == ".json":
                    profile = json.loads(path.read_text(encoding="utf-8-sig")).get("profile")
                    if not isinstance(profile, dict):
                        raise ValueError("Expected an SL5 OSCAL catalog or OSCAL profile")
                    version = profile.get("metadata", {}).get("version")
                    result.source_version = version
                    for imported in profile.get("imports", []):
                        for include in imported.get("include-controls", []):
                            for native_id in include.get("with-ids", []):
                                selected = resolved_controls.get(str(native_id).casefold())
                                raw_selection = {"include": native_id, "selected_control_hash": selected.content_hash if selected else None}
                                result.records.append(record(SOURCE, raw_selection,
                                    source_version=version, reference_id=native_id,
                                    section_id=selected.section_id if selected else None,
                                    title=selected.title if selected else None,
                                    category="profile_control_selection",
                                    description=selected.description if selected else None,
                                    source_file=path.name,
                                    licence="SL5 profile selection CC BY 4.0; resolved NIST control text retains NIST/OSCAL source terms."))
                else:
                    raise ValueError("Expected SL5 OSCAL catalog or profile")
            elif path.suffix.lower() in {".html", ".htm"}:
                parser = Headings(); parser.feed(path.read_text(encoding="utf-8", errors="replace"))
                for section_id, title in parser.items:
                    if title:
                        result.records.append(record(SOURCE, {"id":section_id,"title":title},
                            section_id=section_id, title=title, category="standard_section", source_file=path.name))
            else: raise ValueError("Supported SL5 inputs: OSCAL JSON/XML or downloaded HTML pages")
            result.imported_files.append(path.name)
        except Exception as exc:
            result.parsing_errors.append(ParseIssue(file=path.name, message=str(exc)))
    result.unmapped_records = sum(not item.reference_id for item in result.records)
    result.missing_metadata = missing_counts(result.records)
    if not paths: result.status = "unavailable"
    elif result.parsing_errors and not result.records: result.status = "parse_error"
    return result
