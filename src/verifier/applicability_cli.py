"""CLI for deterministic AIDCSB applicability evaluation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.verifier.applicability import evaluate_jsonl

ROOT = Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "datasets/manifests/aidcsb_facilities.jsonl")
    parser.add_argument("--rules", type=Path, default=ROOT / "rules/applicability_rules.yaml")
    parser.add_argument("--catalog", type=Path, default=ROOT / "taxonomy/security_controls.yaml")
    parser.add_argument("--output", type=Path, default=ROOT / "reports/applicability_evaluations.jsonl")
    args = parser.parse_args(argv)
    summary = evaluate_jsonl(args.input, args.rules, args.output, args.catalog)
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
