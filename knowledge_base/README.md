# Knowledge-base ingestion

Place each downloaded source snapshot under `knowledge_base/incoming/<source-key>/`:

- `sl5/`: SL5 OSCAL JSON/XML or downloaded HTML pages.
- `rand/`: RAND report PDF or extracted text. PDF extraction requires `pypdf`.
- `mitre_attack/`: official ATT&CK STIX 2 JSON bundle.
- `mitre_atlas/`: official ATLAS v6 YAML (preferred) or STIX 2 JSON bundle.
- `nist/`: NIST SP 800-53 OSCAL JSON/XML catalog.
- `threagile/`: Threagile YAML model, Markdown, or HTML documentation.

Run `python -m src.knowledge_base.cli --source all`. The pipeline snapshots successfully parsed local inputs under each source's `raw/`, writes normalized JSONL records, updates `knowledge_base/manifest.json`, writes `knowledge_base/source_mappings.json`, and regenerates `reports/knowledge-base-ingestion-report.json`. It does not fetch remote content automatically. Use upstream release files and retain their published version and license notices. Avoid putting large copyrighted text into descriptions; imported descriptions are normalized and truncated to 1,200 characters. The RAND importer extracts the source-labeled Table 5.1 categories and vector names plus chapter metadata; it does not copy report prose into JSONL records. Keep any raw RAND PDF subject to its publisher terms.

Source IDs in the registry are internal catalog keys. `reference_id` is preserved from the source-native identifier when available. Missing identifiers and metadata remain null and are reported; there are no guessed mappings.
