import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys

from .index import scan


def main():
    parser = argparse.ArgumentParser(description="Synchronize NAS documents into an Obsidian vault.")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--max-bytes", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--config", type=Path, help="JSON indexing policy")
    parser.add_argument("--dry-run", action="store_true", help="preview discovery without writing vault or state")
    parser.add_argument("--expected-source-identity", help="expected synthetic/host source identity DEV:INODE")
    parser.add_argument("--confirm-empty", action="store_true", help="confirm an intentionally empty previously populated source")
    parser.add_argument("--confirm-mass-removal", action="store_true", help="confirm an intentional mass removal")
    parser.add_argument("--require-non-root", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.max_bytes <= 64 * 1024 * 1024:
        parser.error("--max-bytes must be between 1 byte and 64 MiB")
    if args.require_non_root and os.geteuid() == 0:
        parser.error("the container must use a non-root UID")
    os.umask(0o027)
    try:
        config = None
        if args.config:
            with args.config.open("r", encoding="utf-8") as file:
                config = json.load(file)
            if not isinstance(config, dict):
                parser.error("--config must contain a JSON object")
        return scan(args.source, args.output, args.state, args.max_bytes, config=config,
                    dry_run=args.dry_run, expected_identity=args.expected_source_identity,
                    confirm_empty=args.confirm_empty, confirm_mass_removal=args.confirm_mass_removal)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"indexer: {str(exc)!r}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
