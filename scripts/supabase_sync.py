"""List, push, or pull workspace-scoped containment scenarios in Supabase."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from src import ContainmentGraph  # noqa: E402
from src.supabase_store import SupabaseGraphStore  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Synchronize containment scenarios with one Supabase workspace"
    )
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("list", help="list stored scenarios")
    push = subcommands.add_parser(
        "push",
        help="atomically replace one unpinned scenario from JSON",
    )
    push.add_argument("dataset", type=Path)
    pull = subcommands.add_parser("pull", help="download one scenario as JSON")
    pull.add_argument("scenario_id")
    pull.add_argument("output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    store = SupabaseGraphStore.from_environment()
    if args.command == "list":
        print(json.dumps(store.list_scenarios(), indent=2))
    elif args.command == "push":
        result = store.replace_graph(ContainmentGraph.from_json(args.dataset))
        print(json.dumps(result, indent=2))
    elif args.command == "pull":
        graph = store.load_graph(args.scenario_id)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(graph.to_dict(), indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
