from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .io import transform_graph_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="graph-agent",
        description="Convert directed graph connections into per-node softmax probabilities.",
    )
    parser.add_argument("input", type=Path, help="input graph JSON")
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=Path("probability-graph.json"),
        help="output path (default: probability-graph.json)",
    )
    parser.add_argument(
        "--temperature",
        type=float,
        help="softmax temperature; lower is sharper and higher is flatter",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = transform_graph_file(args.input, args.output, temperature=args.temperature)
    except (ValueError, OSError) as exc:
        print(f"graph-agent: {exc}", file=sys.stderr)
        return 2

    print(f"Created {len(result['transitions'])} probabilistic transition(s)")
    print(f"JSON: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
