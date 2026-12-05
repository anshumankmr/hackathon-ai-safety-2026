# Threat taxonomy

The taxonomy is a small, analyst-authored starting set over the imported SL5, RAND, MITRE ATT&CK, MITRE ATLAS, and NIST records. The nine category IDs and `AIDC-*` threat IDs are internal project identifiers; external IDs are stored separately in `mappings.yaml` and remain source-native.

`threat_vectors.yaml` defines categories and threat descriptions, assets, preconditions, evidence requirements, recommendations, and source provenance. `security_controls.yaml` catalogs only the source-native controls referenced by the current mappings. Each control is keyed by `source_id` plus its original `reference_id`; the same NIST control selected by SL5 therefore remains separately attributable to NIST and SL5.

`mappings.yaml` records each threat-to-reference and threat-to-control relationship with a confidence, rationale, and source basis. These are analyst interpretations, not official cross-framework equivalences or evidence that a control is implemented.

Confidence values mean:

- `DIRECT`: source wording or an explicit source relationship directly supports the scoped internal vector.
- `PARTIAL`: the source is relevant, but covers only part of the internal vector or has a different scope.
- `INFERRED`: the relationship depends on analyst reasoning beyond an explicit source statement.
- `UNMAPPED`: no external target is asserted; the rationale and consulted source basis still need to be recorded.

RAND's section 5.1 vector records have no source-assigned threat IDs. They are referenced by the imported section number and exact source title; no synthetic RAND IDs are created. Applicability conditions are qualitative prompts, not executable attack instructions. Recommendations are analyst-authored and require review for a real deployment.

Validate taxonomy shape, uniqueness, provenance, and source references from the repository root:

```sh
python -m src.taxonomy.cli
pytest -q tests/unit/test_taxonomy.py
```
