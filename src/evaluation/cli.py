"""Evaluate independently supplied JSONL predictions against a private reference."""
import argparse
import json
import pathlib

from src.evaluation.scoring import evaluate
from src.verifier.evidence import rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', required=True, type=pathlib.Path)
    parser.add_argument('--predictions', required=True, type=pathlib.Path)
    parser.add_argument('--output', required=True, type=pathlib.Path)
    args = parser.parse_args()
    metrics = evaluate(rows(args.reference), rows(args.predictions))
    with args.output.open('x') as stream:
        stream.write(json.dumps(metrics, indent=2) + '\n')
    print(json.dumps(metrics, indent=2))


if __name__ == '__main__':
    main()
