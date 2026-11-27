import argparse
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
    parser.add_argument("--require-non-root", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not 1 <= args.max_bytes < sys.maxsize:
        parser.error("--max-bytes must be a positive supported byte count")
    if args.require_non_root and os.geteuid() == 0:
        parser.error("the container must use a non-root UID")
    os.umask(0o027)
    try:
        return scan(args.source, args.output, args.state, args.max_bytes)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"indexer: {str(exc)!r}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
