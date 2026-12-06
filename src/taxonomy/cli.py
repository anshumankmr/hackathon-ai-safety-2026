"""Validate internal taxonomy mappings against the local security knowledge base."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.taxonomy.validation import validate_taxonomy_files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--taxonomy", type=Path, default=Path("taxonomy"))
    parser.add_argument("--knowledge-base", type=Path, default=Path("knowledge_base"))
    args = parser.parse_args()
    result = validate_taxonomy_files(args.taxonomy, args.knowledge_base)
    print(json.dumps({"valid": True, **result}, indent=2))


if __name__ == "__main__":
    main()
