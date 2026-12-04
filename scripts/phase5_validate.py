"""Owner-run Phase 5 source and mount preflight.

Default checks inspect path metadata only. Mount-table verification runs only
when the owner supplies the expected filesystem and mount source.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import stat
import subprocess


ROOT = Path(__file__).resolve().parents[1]
BAD_PATH_MARKERS = ("/production", "/mnt/", "/nas/", "/data/", "/var/lib/docker/")


def real_path(path: Path) -> Path:
    return Path(os.path.realpath(path))


def has_symlink_component(path: Path) -> bool:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current /= part
        if current.is_symlink():
            return True
    return False


def paths_overlap(paths: tuple[Path, ...]) -> bool:
    return any(
        left == right or left in right.parents or right in left.parents
        for index, left in enumerate(paths)
        for right in paths[index + 1 :]
    )


def identity(path: Path) -> str:
    metadata = os.stat(path, follow_symlinks=False)
    return f"{metadata.st_dev}:{metadata.st_ino}"


def mount_record(source: Path) -> dict[str, str]:
    result = subprocess.run(
        ["findmnt", "--json", "--target", str(source), "--output", "TARGET,SOURCE,FSTYPE,OPTIONS"],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    if result.returncode != 0:
        raise RuntimeError("findmnt did not return an effective mount record")
    try:
        record = json.loads(result.stdout)["filesystems"][0]
    except (KeyError, IndexError, json.JSONDecodeError, TypeError) as exc:
        raise RuntimeError("findmnt returned an invalid mount record") from exc
    return {key: str(record.get(key, "")) for key in ("target", "source", "fstype", "options")}


def preflight(
    source: Path,
    output: Path,
    state: Path,
    *,
    expected_identity: str | None = None,
    expected_fstype: str | None = None,
    expected_mount_source: str | None = None,
    approved_pilot_source: Path | None = None,
) -> dict[str, object]:
    paths = (source, output, state)
    if any(has_symlink_component(path) for path in paths):
        raise ValueError("symlink aliases are not permitted for preflight paths")
    resolved = tuple(real_path(path) for path in paths)
    approved_resolved = real_path(approved_pilot_source) if approved_pilot_source else None
    if approved_pilot_source and has_symlink_component(approved_pilot_source):
        raise ValueError("approved pilot source may not contain a symlink alias")
    if approved_resolved and approved_resolved != resolved[0]:
        raise ValueError("approved pilot source must exactly match the source path")
    for index, path in enumerate(resolved):
        for marker in BAD_PATH_MARKERS:
            if marker in str(path).lower():
                approved_source = (
                    index == 0
                    and marker == "/mnt/"
                    and approved_resolved is not None
                    and path == approved_resolved
                )
                if not approved_source:
                    raise ValueError("refusing a production or infrastructure path")
    if not all(path.is_dir() for path in paths):
        raise ValueError("source, output, and state must be existing directories")
    if paths_overlap(resolved):
        raise ValueError("source, output, and state must be disjoint")
    if stat.S_IMODE(os.stat(state, follow_symlinks=False).st_mode) & 0o077:
        raise ValueError("state directory must be private")
    if stat.S_IMODE(os.stat(output, follow_symlinks=False).st_mode) & 0o022:
        raise ValueError("output directory must not be group/world writable")
    actual_identity = identity(source)
    if expected_identity and expected_identity != actual_identity:
        raise ValueError("source identity does not match the expected identity")

    result: dict[str, object] = {
        "status": "PASS",
        "source_identity_match": not bool(expected_identity) or expected_identity == actual_identity,
        "source_mode_write_bits_clear": not bool(stat.S_IMODE(os.stat(source, follow_symlinks=False).st_mode) & 0o222),
        "source_output_state_disjoint": True,
        "state_private": True,
        "output_not_group_world_writable": True,
        "mount_record_checked": False,
    }
    if expected_fstype or expected_mount_source:
        record = mount_record(source)
        result["mount_record_checked"] = True
        result["mount_fstype_match"] = not bool(expected_fstype) or record["fstype"] == expected_fstype
        result["mount_source_match"] = not bool(expected_mount_source) or record["source"] == expected_mount_source
        result["mount_options_include_ro"] = "ro" in {item.strip() for item in record["options"].split(",")}
        if not result["mount_fstype_match"] or not result["mount_source_match"] or not result["mount_options_include_ro"]:
            raise ValueError("effective source mount does not match the approved read-only expectation")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the owner-controlled Phase 5 source preflight.")
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--expected-source-identity")
    parser.add_argument("--expected-fstype", help="owner-approved filesystem type, such as cifs")
    parser.add_argument("--expected-mount-source", help="owner-approved findmnt SOURCE value")
    parser.add_argument(
        "--approved-pilot-source",
        type=Path,
        help="exact owner-approved source path; required to permit a restricted /mnt source",
    )
    args = parser.parse_args()
    try:
        result = preflight(
            args.source,
            args.output,
            args.state,
            expected_identity=args.expected_source_identity,
            expected_fstype=args.expected_fstype,
            expected_mount_source=args.expected_mount_source,
            approved_pilot_source=args.approved_pilot_source,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        print(json.dumps({"status": "FAIL", "error": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
