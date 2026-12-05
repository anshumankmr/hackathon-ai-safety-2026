from __future__ import annotations

import argparse
import json
import shutil
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Callable

from .sources import mitre_attack, mitre_atlas, nist, rand, sl5, threagile
from .sources.common import ImportResult, ParseIssue
from .sources.common import sha256_bytes

ROOT = Path(__file__).resolve().parents[2]
INPUT_ROOT = ROOT / "knowledge_base" / "incoming"
KB_ROOT = ROOT / "knowledge_base"
REPORT_PATH = ROOT / "reports" / "knowledge-base-ingestion-report.json"
SOURCES: dict[str, tuple[dict, Callable]] = {
    "sl5": (sl5.SOURCE, sl5.ingest),
    "rand": (rand.SOURCE, rand.ingest),
    "mitre_attack": (mitre_attack.SOURCE, mitre_attack.ingest),
    "mitre_atlas": (mitre_atlas.SOURCE, mitre_atlas.ingest),
    "nist": (nist.SOURCE, nist.ingest),
    "threagile": (threagile.SOURCE, threagile.ingest),
}


def source_mapping() -> dict:
    formats_by_key = {
        "sl5": ["OSCAL JSON/XML", "downloaded HTML"],
        "rand": ["PDF", "text"],
        "mitre_attack": ["STIX 2 JSON bundle"],
        "mitre_atlas": ["official ATLAS v6 YAML", "STIX 2 JSON bundle"],
        "nist": ["OSCAL JSON/XML catalog"],
        "threagile": ["YAML model", "Markdown", "HTML"],
    }
    identifier_locators = {
        "sl5": "OSCAL control id or profile imports[].include-controls[].with-ids[] (NIST IDs are preserved as the profile references them)",
        "rand": "Publisher section heading/number when present; this report does not assign threat IDs",
        "mitre_attack": "STIX external_references[].external_id where source_name is mitre-attack",
        "mitre_atlas": "ATLAS YAML object id or source-native STIX external_id",
        "nist": "OSCAL control id",
        "threagile": "YAML model risk_categories key when supplied by the model author; documentation sections have no assigned ID",
    }
    return {
        "schema_version": "1.0",
        "mapping_policy": "source_id values below are stable internal catalog keys; reference_id values are copied from source-native identifiers when present.",
        "sources": [
            {"source_id": source["source_id"], "source_name": source["source_name"],
             "source_url": source["source_url"], "local_input_directory": f"knowledge_base/incoming/{key}",
             "record_output": f"knowledge_base/{key}/records.jsonl", "formats": formats_by_key[key],
             "reference_id_locator": identifier_locators[key]}
            for key, (source, _) in SOURCES.items()
        ]
    }


def discover_files(directory: Path) -> list[Path]:
    return sorted(path for path in directory.rglob("*") if path.is_file() and path.name != ".gitkeep") if directory.exists() else []


def write_jsonl(path: Path, records) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as stream:
        for item in records:
            stream.write(item.model_dump_json(exclude_none=False) + "\n")


def run_ingestion(source_keys: list[str] | None = None, *, input_root: Path = INPUT_ROOT,
                  kb_root: Path = KB_ROOT, report_path: Path = REPORT_PATH) -> dict:
    chosen = source_keys or list(SOURCES)
    results: list[ImportResult] = []
    manifest_sources = []
    for key in chosen:
        if key not in SOURCES:
            raise ValueError(f"Unknown source {key!r}; choose from {', '.join(SOURCES)}")
        spec, importer = SOURCES[key]
        files = discover_files(input_root / key)
        result = importer(files)
        if key == "rand" and not files:
            result.status = "not_imported"
            result.notes.append("The public report landing page is known, but no local full-text file was supplied. The pipeline did not copy the copyrighted report; supply an authorized PDF/text file to import concise section summaries.")
        source_dir = kb_root / key
        source_dir.mkdir(parents=True, exist_ok=True)
        raw_dir = source_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        for path in files:
            # Retain the source file snapshot. Avoid copying a file onto itself.
            dest = raw_dir / path.name
            if path.resolve() != dest.resolve(): shutil.copy2(path, dest)
        result = result.model_copy(update={"imported_files": [str((raw_dir / p.name).relative_to(kb_root)).replace("\\", "/") for p in files if p.name in result.imported_files]})
        write_jsonl(source_dir / "records.jsonl", result.records)
        results.append(result)
        manifest_sources.append({
            "source_id": spec["source_id"], "source_name": spec["source_name"],
            "source_url": spec["source_url"], "source_version": result.source_version,
            "retrieval_date": date.today().isoformat() if result.imported_files else None,
            "status": result.status, "record_count": len(result.records),
            "unmapped_record_count": result.unmapped_records,
            "missing_metadata": result.missing_metadata,
            "parsing_error_count": len(result.parsing_errors),
            "imported_files": result.imported_files,
            "source_file_hashes": [
                {"file": str((raw_dir / path.name).relative_to(kb_root)).replace("\\", "/"),
                 "sha256": sha256_bytes((raw_dir / path.name).read_bytes()),
                 "bytes": (raw_dir / path.name).stat().st_size}
                for path in files if (raw_dir / path.name).exists()
            ],
            "licence_or_usage": spec.get("licence"),
            "availability_note": None if result.imported_files else "No local source file supplied. Importer is ready; source payload was not fetched or fabricated.",
        })
    manifest = {"schema_version":"1.0", "generated_at":datetime.now(timezone.utc).isoformat(),
        "mapping_policy":"Internal source keys map to public source names/URLs. External reference IDs are preserved verbatim; absent values remain null.",
        "sources":manifest_sources}
    kb_root.mkdir(parents=True, exist_ok=True)
    (kb_root / "source_mappings.json").write_text(json.dumps(source_mapping(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (kb_root / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    aggregated_missing: dict[str, int] = {}
    for item in results:
        for field, count in item.missing_metadata.items():
            aggregated_missing[field] = aggregated_missing.get(field, 0) + count
    report = {"generated_at":manifest["generated_at"],
        "summary":{"sources_total":len(results), "sources_imported":sum(r.status == "imported" and bool(r.imported_files) for r in results),
        "sources_unavailable":sum(r.status == "unavailable" for r in results),
        "sources_not_imported":sum(r.status == "not_imported" for r in results),
        "records_extracted":sum(len(r.records) for r in results),
        "unmapped_records":sum(r.unmapped_records for r in results),
        "missing_metadata":aggregated_missing,
        "parsing_errors":sum(len(r.parsing_errors) for r in results)},
        "sources":[r.model_dump(mode="json") for r in results]}
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Ingest locally downloaded public security references into the AI-DC Sentinel knowledge base.")
    parser.add_argument("--source", choices=["all", *SOURCES], default="all")
    parser.add_argument("--input-root", type=Path, default=INPUT_ROOT)
    parser.add_argument("--kb-root", type=Path, default=KB_ROOT)
    parser.add_argument("--report", type=Path, default=REPORT_PATH)
    args = parser.parse_args()
    keys = list(SOURCES) if args.source == "all" else [args.source]
    report = run_ingestion(keys, input_root=args.input_root, kb_root=args.kb_root, report_path=args.report)
    print(json.dumps(report["summary"], indent=2))

if __name__ == "__main__": main()

