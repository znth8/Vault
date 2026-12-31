"""CLI for local Vault snapshot research and verification."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import build_snapshot, restore_snapshot, verify_snapshot


def main() -> int:
    parser = argparse.ArgumentParser(description="Create, verify and restore research snapshots.")
    sub = parser.add_subparsers(dest="command", required=True)
    pack = sub.add_parser("pack")
    pack.add_argument("source", type=Path)
    pack.add_argument("--output", required=True, type=Path)
    pack.add_argument("--snapshot-id", required=True)
    pack.add_argument("--data-classification", choices=("public", "synthetic"), default="synthetic")
    verify = sub.add_parser("verify")
    verify.add_argument("archive", type=Path)
    verify.add_argument("manifest", type=Path)
    restore = sub.add_parser("restore")
    restore.add_argument("archive", type=Path)
    restore.add_argument("manifest", type=Path)
    restore.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            result = build_snapshot(args.source, args.output, snapshot_id=args.snapshot_id, data_classification=args.data_classification)
        elif args.command == "verify":
            result = verify_snapshot(args.archive, args.manifest)
        else:
            result = restore_snapshot(args.archive, args.manifest, args.destination)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.exit(2, f"VAULT_ERROR: {type(exc).__name__}: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
