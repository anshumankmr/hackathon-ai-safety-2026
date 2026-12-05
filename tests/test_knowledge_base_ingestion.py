"""Validate an offline knowledge-base ingest with local downloaded files."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from src.knowledge_base.cli import run_ingestion
from src.knowledge_base.sources.common import KnowledgeRecord
from src.knowledge_base.sources.mitre_attack import ingest as ingest_attack
from src.knowledge_base.sources.nist import ingest as ingest_nist
from src.knowledge_base.sources.mitre_atlas import ingest as ingest_atlas
from src.knowledge_base.sources.rand import ingest as ingest_rand


class KnowledgeBaseIngestionTests(unittest.TestCase):
    def test_stix_external_identifier_and_provenance_are_preserved(self):
        fixture = {
            "type":"bundle", "objects":[{"type":"attack-pattern", "id":"attack-pattern--x",
            "name":"Example technique", "description":"Short description", "x_mitre_version":"1.2",
            "external_references":[{"source_name":"mitre-attack", "external_id":"T0001"}]}]}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bundle.json"; path.write_text(json.dumps(fixture), encoding="utf-8")
            result = ingest_attack([path])
        self.assertEqual(len(result.records), 1)
        item = result.records[0]
        self.assertEqual(item.reference_id, "T0001")
        self.assertEqual(item.source_id, "mitre_attack")
        self.assertEqual(len(item.content_hash), 64)
        self.assertEqual(item.source_file, "bundle.json")

    def test_nist_oscal_control_identifier_is_retained(self):
        fixture = {"catalog":{"metadata":{"title":"Catalog", "version":"5.2.0"},
            "groups":[{"id":"access-control", "controls":[{"id":"ac-1", "title":"Policy", "parts":[{"prose":"A concise control statement."}]}]}]}}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "catalog.json"; path.write_text(json.dumps(fixture), encoding="utf-8")
            result = ingest_nist([path])
        self.assertEqual(result.records[0].reference_id, "ac-1")
        self.assertEqual(result.records[0].section_id, "access-control")
        self.assertEqual(result.records[0].source_version, "5.2.0")
        self.assertEqual(result.source_version, "5.2.0")

    def test_atlas_yaml_native_identifier_and_version_are_retained(self):
        import yaml
        fixture = {"collection":{"version":"2026.11"}, "techniques":{
            "AML.T0000":{"id":"AML.T0000", "name":"Example", "description":"Concise description"}},
            "tactics":{}, "mitigations":{}, "case-studies":{}, "entities":{}, "software":{}}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "atlas.yaml"; path.write_text(yaml.safe_dump(fixture), encoding="utf-8")
            result = ingest_atlas([path])
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0].reference_id, "AML.T0000")
        self.assertEqual(result.records[0].source_version, "2026.11")
        self.assertEqual(result.records[0].category, "technique")

    def test_rand_text_import_keeps_chapter_metadata_without_prose(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "rand.txt"
            path.write_text("CHAPTER 2\nScope\nLong copyrighted report text must not be emitted.\n", encoding="utf-8")
            result = ingest_rand([path])
        self.assertEqual(len(result.records), 1)
        self.assertEqual(result.records[0].section_id, "2")
        self.assertEqual(result.records[0].title, "Scope")
        self.assertIsNone(result.records[0].description)

    def test_rand_pdf_table_extracts_source_categories_and_vectors(self):
        source_pdf = Path(__file__).parents[1] / "knowledge_base" / "rand" / "raw" / "RAND_RRA2849-1.pdf"
        if not source_pdf.exists():
            self.skipTest("RAND source PDF is not included in this checkout")
        result = ingest_rand([source_pdf])
        vectors = [record for record in result.records if record.section_id == "5.1"]
        self.assertEqual(len(vectors), 38)
        self.assertEqual(len({record.category for record in vectors}), 9)
        self.assertTrue(all(record.reference_id is None and record.description is None for record in vectors))

    def test_all_sources_without_inputs_are_reported_unavailable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            report = run_ingestion(input_root=root / "in", kb_root=root / "kb", report_path=root / "report.json")
            self.assertEqual(report["summary"]["sources_total"], 6)
            self.assertEqual(report["summary"]["sources_unavailable"], 5)
            self.assertEqual(report["summary"]["sources_not_imported"], 1)
            self.assertEqual(report["summary"]["records_extracted"], 0)
            manifest = json.loads((root / "kb" / "manifest.json").read_text(encoding="utf-8"))
            self.assertTrue(all(source["source_version"] is None for source in manifest["sources"]))

    def test_invalid_local_file_is_reported_as_parse_error(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); source_dir = root / "in" / "nist"; source_dir.mkdir(parents=True)
            (source_dir / "bad.json").write_text("{}", encoding="utf-8")
            report = run_ingestion(["nist"], input_root=root / "in", kb_root=root / "kb", report_path=root / "report.json")
        self.assertEqual(report["summary"]["parsing_errors"], 1)
        self.assertEqual(report["sources"][0]["parsing_errors"][0]["file"], "bad.json")

if __name__ == "__main__": unittest.main()
