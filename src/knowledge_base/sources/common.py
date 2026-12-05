from __future__ import annotations

import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict


class KnowledgeRecord(BaseModel):
    """Normalized reference record. Optional values remain null when the source omits them."""
    model_config = ConfigDict(extra="forbid")
    source_id: str
    source_name: str
    source_url: str
    source_version: str | None = None
    section_id: str | None = None
    reference_id: str | None = None
    title: str | None = None
    category: str | None = None
    description: str | None = None
    retrieval_date: date
    content_hash: str
    licence: str | None = None
    source_file: str | None = None


class ParseIssue(BaseModel):
    file: str
    message: str


class ImportResult(BaseModel):
    source_id: str
    source_name: str
    source_url: str
    licence: str | None = None
    source_version: str | None = None
    status: str
    records: list[KnowledgeRecord] = []
    unmapped_records: int = 0
    missing_metadata: dict[str, int] = {}
    parsing_errors: list[ParseIssue] = []
    imported_files: list[str] = []
    notes: list[str] = []


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stable_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                         default=lambda item: item.isoformat() if hasattr(item, "isoformat") else str(item)).encode("utf-8")
    return sha256_bytes(encoded)


def record(source: dict[str, Any], raw: Any, *, source_version: str | None = None,
           section_id: str | None = None, reference_id: str | None = None,
           title: str | None = None, category: str | None = None,
           description: str | None = None, source_file: str | None = None,
           licence: str | None = None) -> KnowledgeRecord:
    summary = " ".join((description or "").split())[:1200] or None
    return KnowledgeRecord(source_id=source["source_id"], source_name=source["source_name"],
        source_url=source["source_url"], source_version=source_version,
        section_id=section_id, reference_id=reference_id, title=title,
        category=category, description=summary, retrieval_date=date.today(),
        content_hash=stable_hash(raw), licence=licence or source.get("licence"), source_file=source_file)


def missing_counts(records: list[KnowledgeRecord]) -> dict[str, int]:
    fields = ("source_version", "section_id", "reference_id", "title", "category", "description", "licence")
    return {field: sum(getattr(item, field) is None for item in records) for field in fields
            if any(getattr(item, field) is None for item in records)}


def text_value(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return " ".join(filter(None, (text_value(item) for item in value))) or None
    if isinstance(value, dict):
        return value.get("prose") or value.get("text") or value.get("description")
    return None


def walk_oscal_controls(catalog: dict[str, Any], source: dict[str, Any], file_name: str) -> list[KnowledgeRecord]:
    metadata = catalog.get("metadata", {})
    version = metadata.get("version")
    records: list[KnowledgeRecord] = []
    def visit(groups: list[dict[str, Any]], parent_id: str | None = None) -> None:
        for group in groups:
            group_id = group.get("id") or parent_id
            for control in group.get("controls", []):
                rid = control.get("id")
                title = control.get("title")
                parts = control.get("parts", [])
                desc = " ".join(filter(None, (text_value(p.get("prose")) for p in parts))) or None
                records.append(record(source, control, source_version=version,
                    section_id=group_id, reference_id=rid, title=title,
                    category="security_control", description=desc, source_file=file_name))
                visit(control.get("controls", []), group_id)
            visit(group.get("groups", []), group_id)
    visit(catalog.get("groups", []))
    return records


def oscal_json_to_catalog(payload: dict[str, Any]) -> dict[str, Any] | None:
    if "catalog" in payload and isinstance(payload["catalog"], dict):
        return payload["catalog"]
    if "groups" in payload and "metadata" in payload:
        return payload
    return None


def oscal_xml_to_catalog(path: Path) -> dict[str, Any]:
    """Convert only the OSCAL catalog control/group fields needed by this pipeline."""
    import xml.etree.ElementTree as ET
    root = ET.parse(path).getroot()
    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]
    def node(el: ET.Element) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if "id" in el.attrib:
            result["id"] = el.attrib["id"]
        for child in el:
            key = local(child.tag)
            if key == "title":
                result["title"] = "".join(child.itertext()).strip()
            elif key == "metadata":
                result["metadata"] = {local(c.tag): "".join(c.itertext()).strip() for c in child}
            elif key == "part":
                result.setdefault("parts", []).append({"prose": "".join(child.itertext()).strip()})
            elif key in ("control", "group"):
                result.setdefault("controls" if key == "control" else "groups", []).append(node(child))
        return result
    return node(root)
