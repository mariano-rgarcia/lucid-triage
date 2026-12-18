"""Command line entry point: ``lucid-triage evaluate ...``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .data import find_csvs, load_csvs
from .detectors import DETECTORS
from .scoring import score


def _evaluate(args: argparse.Namespace) -> int:
    paths = find_csvs(args.data) if Path(args.data).is_dir() else [Path(args.data)]
    flows = load_csvs(paths, sample=args.sample, seed=args.seed)
    print(f"Loaded {len(flows):,} flows from {len(paths)} file(s); "
          f"{int(flows['is_attack'].sum()):,} are attacks.\n")

    detector = DETECTORS[args.detector]().fit(flows)
    predictions = detector.predict(flows)
    result = score(flows["is_attack"], predictions, labels=flows["label"])

    print(f"Detector: {detector.name}\n")
    print(result.report())

    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        payload = {"detector": detector.name, "flows": len(flows), **result.to_dict()}
        Path(args.json).write_text(json.dumps(payload, indent=2))
        print(f"\nSaved {args.json}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lucid-triage")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="score a detector against labeled flows")
    ev.add_argument("--data", required=True,
                    help="a CSV file or a folder of CSV files (CIC-IDS2017 format)")
    ev.add_argument("--detector", choices=sorted(DETECTORS), default="threshold")
    ev.add_argument("--sample", type=int, default=None,
                    help="score a random subset of N flows")
    ev.add_argument("--seed", type=int, default=42)
    ev.add_argument("--json", help="also write the scores to this JSON file")
    ev.set_defaults(func=_evaluate)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
