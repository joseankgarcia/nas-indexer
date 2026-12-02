from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parents[1]
PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"
BLOCKED = "BLOCKED"
REQUIRED_ENV = (
    "P4_PROJECT",
    "P4_RUN_ID",
    "P4_ROOT",
    "P4_BASE_REPO_DIGEST",
    "P4_BASE_IMAGE_ID",
    "P4_IMAGE_ID",
    "NAS_SOURCE_DIR",
    "NAS_VAULT_DIR",
    "NAS_STATE_DIR",
)
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")
RUN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")
BAD_PATH_MARKERS = ("production", "/mnt/", "/nas/", "/data/", "/var/lib/docker/", "/opt/docker/services/")
BASE_DIGEST_RE = re.compile(r"^[^/\s]+@sha256:[0-9a-f]{64}$")
IMAGE_ID_RE = re.compile(r"^(?:sha256:)?[0-9a-f]{64}$")
EXECUTION_ID_RE = re.compile(r"^[0-9]{8}t[0-9]{6}z-[0-9a-f]{32}$")
VALIDATION_CATEGORIES = ("functional", "recovery", "security", "pdf", "resources")


def normalize_run_id(value: str) -> str:
    return re.sub(r"[^a-z0-9_-]", "-", value.strip().lower())


def normalize_project(run_id: str) -> str:
    return f"nas-indexer-phase4-{normalize_run_id(run_id)}"


def reconcile_session_identity(env: dict[str, str]) -> tuple[dict[str, str], list[dict]]:
    reconciled = dict(env)
    diagnostics: list[dict] = []
    raw_run_id = reconciled["P4_RUN_ID"].strip()
    root_value = reconciled["P4_ROOT"].strip()

    if raw_run_id:
        normalized = normalize_run_id(raw_run_id)
        if raw_run_id != normalized:
            reconciled["P4_RUN_ID"] = normalized
            diagnostics.append(result(PASS, "preflight", "legacy-run-id-normalized",
                                      detail="P4_RUN_ID was normalized for recovery",
                                      normalized_run_id=normalized))

    run_id = reconciled["P4_RUN_ID"]
    if not run_id and root_value:
        root_name = Path(root_value).name
        prefix = ".phase4-synthetic."
        if root_name.startswith(prefix):
            run_id = normalize_run_id(root_name[len(prefix):])
            reconciled["P4_RUN_ID"] = run_id
            diagnostics.append(result(PASS, "preflight", "recovered-run-id",
                                      detail="P4_RUN_ID recovered from P4_ROOT",
                                      normalized_run_id=run_id))

    if run_id:
        expected_project = normalize_project(run_id)
        if not reconciled["P4_PROJECT"]:
            reconciled["P4_PROJECT"] = expected_project
            diagnostics.append(result(PASS, "preflight", "recovered-project",
                                      detail="P4_PROJECT recovered from P4_RUN_ID",
                                      normalized_project=expected_project))
        else:
            normalized_project = normalize_project(run_id)
            provided_project = reconciled["P4_PROJECT"].strip().lower()
            if provided_project == normalized_project:
                reconciled["P4_PROJECT"] = normalized_project
            else:
                diagnostics.append(result(BLOCKED, "preflight", "project-run-id-mismatch",
                                          detail=f"P4_PROJECT must be {normalized_project!r} for P4_RUN_ID {run_id!r}",
                                          normalized_project=normalized_project))

    if run_id and root_value:
        root_name = Path(root_value).name
        prefix = ".phase4-synthetic."
        if root_name.startswith(prefix):
            root_run_id = normalize_run_id(root_name[len(prefix):])
            if root_run_id != run_id:
                diagnostics.append(result(BLOCKED, "preflight", "root-run-id-mismatch",
                                          detail="P4_ROOT run suffix does not match P4_RUN_ID",
                                          normalized_run_id=run_id))
    return reconciled, diagnostics


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def overall_status(results: Iterable[dict]) -> tuple[str, dict[str, int]]:
    items = list(results)
    counts = {status: sum(1 for item in items if item["status"] == status) for status in (PASS, FAIL, SKIP, BLOCKED)}
    if counts[FAIL]:
        return "FAIL", counts
    if counts[BLOCKED]:
        return "BLOCKED", counts
    if counts[SKIP]:
        return "SKIP", counts
    return "PASS", counts


def run(command: list[str], cwd: Path | None = None, timeout: int = 120) -> dict:
    started = time.perf_counter()
    try:
        result = subprocess.run(
            command,
            cwd=cwd or ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        elapsed = time.perf_counter() - started
        return {
            "command": command,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "wall_seconds": round(elapsed, 6),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "command": command,
            "returncode": 124,
            "stdout": exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
            "stderr": exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or ""),
            "wall_seconds": float(timeout),
            "timeout": True,
        }


def result(status: str, category: str, name: str, **details: object) -> dict:
    return {"status": status, "category": category, "name": name, **details}


def concurrent_launch_is_valid(codes: list[int], outputs: list[tuple[str, str]]) -> bool:
    """Accept one completed scan and one verified cooperative-lock rejection."""
    if len(codes) != 2 or len(outputs) != 2:
        return False
    contention_markers = ("errno 11", "resource temporarily unavailable")
    contention_rejections = sum(
        code == 2 and any(
            marker in f"{stdout}\n{stderr}".lower()
            for marker in contention_markers
        )
        for code, (stdout, stderr) in zip(codes, outputs)
    )
    return codes.count(0) == 1 and contention_rejections == 1


def sanitize(text: str) -> str:
    replacements = (
        str(ROOT),
        os.environ.get("P4_ROOT", ""),
        os.environ.get("NAS_SOURCE_DIR", ""),
        os.environ.get("NAS_VAULT_DIR", ""),
        os.environ.get("NAS_STATE_DIR", ""),
    )
    value = text
    for item in replacements:
        if item:
            value = value.replace(item, "<P4_PATH>")
    value = re.sub(r"[A-Za-z][A-Za-z0-9.-]+/[A-Za-z0-9_-]+@sha256:[0-9a-f]+", "<IMAGE_DIGEST>", value)
    value = re.sub(r"[A-Za-z][A-Za-z0-9_.-]*@sha256:[0-9a-f]{64}", "<IMAGE_DIGEST>", value)
    value = re.sub(r"sha256:[0-9a-f]{64}", "<SHA256>", value)
    value = re.sub(r"(token|password|secret)=\S+", r"\1=<REDACTED>", value, flags=re.I)
    return value


def digest_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical_synthetic_path(value: str) -> Path:
    path = Path(value).resolve(strict=False)
    if not str(path).startswith(str(ROOT.resolve()) + "/"):
        raise ValueError("path is outside the repository workspace")
    if "production" in str(path).lower() or any(marker in str(path).lower() for marker in BAD_PATH_MARKERS):
        raise ValueError("unsafe production or infrastructure path")
    return path


def validation_root(value: str) -> Path:
    raw_path = Path(value)
    if raw_path.is_symlink():
        raise ValueError("P4_ROOT may not be a symlink")
    root = canonical_synthetic_path(value)
    if not root.name.startswith(".phase4-synthetic."):
        raise ValueError("P4_ROOT is not a .phase4-synthetic.* directory")
    return root


def acquire_validation_lock(evidence_dir: Path) -> int | None:
    if evidence_dir.is_symlink():
        raise ValueError("validation evidence directory may not be a symlink")
    evidence_dir.mkdir(parents=True, exist_ok=True)
    if evidence_dir.is_symlink():
        raise ValueError("validation evidence directory may not be a symlink")
    lock_path = evidence_dir / ".phase4-validation.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError("validation lock must be a regular single-link file")
        if stat.S_IMODE(metadata.st_mode) & 0o077:
            raise PermissionError("validation lock permissions must be private")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd
    except Exception:
        if fd >= 0:
            os.close(fd)
        raise


def release_validation_lock(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def write_json_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            json.dump(payload, stream, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def execution_record(execution: dict) -> dict:
    record = {
        "execution_id": execution["execution_id"],
        "requested_category": execution["requested_category"],
        "started_at": execution["started_at"],
        "completed_at": execution["completed_at"],
        "status": execution["status"],
        "overall_status": execution["overall_status"],
        "counts": execution["counts"],
        "p4_project": execution["p4_project"],
        "p4_run_id": execution["p4_run_id"],
        "base_repo_digest": execution["base_repo_digest"],
        "base_image_id": execution["base_image_id"],
        "image_id": execution["image_id"],
        "run_directory": execution["run_directory"],
        "scenario_directory": execution["scenario_directory"],
    }
    if "error" in execution:
        record["error"] = execution["error"]
    return record


def begin_execution(root: Path, requested_category: str, env: dict[str, str]) -> tuple[dict, Path]:
    evidence_dir = root / "evidence"
    runs_dir = evidence_dir / "runs"
    scenarios_dir = root / "scenarios"
    for directory in (evidence_dir, runs_dir, scenarios_dir):
        if directory.is_symlink():
            raise ValueError(f"{directory.name} directory may not be a symlink")
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if directory.is_symlink():
            raise ValueError(f"{directory.name} directory may not be a symlink")

    execution_id = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime()).lower()}-{uuid.uuid4().hex}"
    run_directory = runs_dir / execution_id
    scenario_directory = scenarios_dir / execution_id
    record = {
        "execution_id": execution_id,
        "requested_category": requested_category,
        "started_at": utc_now(),
        "completed_at": None,
        "status": "RUNNING",
        "overall_status": None,
        "counts": None,
        "p4_project": env["P4_PROJECT"],
        "p4_run_id": env["P4_RUN_ID"],
        "base_repo_digest": env["P4_BASE_REPO_DIGEST"],
        "base_image_id": env["P4_BASE_IMAGE_ID"],
        "image_id": env["P4_IMAGE_ID"],
        "run_directory": str(run_directory.relative_to(root)),
        "scenario_directory": str(scenario_directory.relative_to(root)),
    }
    write_json_atomic(evidence_dir / "latest-run.json", record)
    try:
        run_directory.mkdir(mode=0o700)
        scenario_directory.mkdir(mode=0o700)
        write_json_atomic(run_directory / "execution.json", record)
    except Exception as exc:
        record.update({
            "completed_at": utc_now(),
            "status": "FAILED",
            "overall_status": "FAIL",
            "error": sanitize(f"{type(exc).__name__}: {exc}"),
        })
        write_json_atomic(evidence_dir / "latest-run.json", record)
        raise
    return record, run_directory


def complete_execution(
    root: Path,
    run_directory: Path,
    env: dict[str, str],
    execution: dict,
    status: str,
    results: list[dict],
) -> tuple[str, dict[str, int]]:
    overall, counts = overall_status(results)
    execution["completed_at"] = utc_now()
    execution["status"] = status
    execution["overall_status"] = overall
    execution["counts"] = counts
    write_reports(env, run_directory, execution, results)
    record = execution_record(execution)
    write_json_atomic(run_directory / "execution.json", record)
    write_json_atomic(root / "evidence" / "latest-run.json", record)
    return overall, counts


def preflight() -> tuple[list[dict], dict[str, str]]:
    failures: list[dict] = []
    env = {key: os.environ.get(key, "") for key in REQUIRED_ENV}
    env, reconciliation = reconcile_session_identity(env)
    failures.extend(reconciliation)
    for key in REQUIRED_ENV:
        if not env[key]:
            failures.append(result(BLOCKED, "preflight", f"missing-{key}", detail=f"{key} is not set"))

    project = env["P4_PROJECT"]
    if project and (project != project.lower() or not PROJECT_RE.match(project)):
        failures.append(result(BLOCKED, "preflight", "invalid-project", detail="P4_PROJECT must be lowercase Docker-compatible"))
    if env["P4_RUN_ID"] and not RUN_ID_RE.match(env["P4_RUN_ID"]):
        failures.append(result(BLOCKED, "preflight", "invalid-run-id", detail="P4_RUN_ID contains invalid characters"))

    if env["P4_ROOT"]:
        try:
            root = validation_root(env["P4_ROOT"])
            if root.name and not root.name.startswith(".phase4-synthetic."):
                failures.append(result(BLOCKED, "preflight", "unexpected-root", detail="P4_ROOT is not a .phase4-synthetic.* directory"))
        except ValueError as exc:
            failures.append(result(BLOCKED, "preflight", "unsafe-root", detail=str(exc)))

    for key in ("NAS_SOURCE_DIR", "NAS_VAULT_DIR", "NAS_STATE_DIR"):
        value = env[key]
        if not value:
            continue
        try:
            if Path(value).is_symlink():
                failures.append(result(BLOCKED, "preflight", f"symlink-{key}", detail=f"{key} may not be a symlink"))
                continue
            path = canonical_synthetic_path(value)
            if not path.exists():
                failures.append(result(BLOCKED, "preflight", f"missing-{key}", detail=f"{key} directory does not exist"))
        except ValueError as exc:
            failures.append(result(BLOCKED, "preflight", f"unsafe-{key}", detail=str(exc)))

    if env["P4_ROOT"] and env["NAS_SOURCE_DIR"]:
        try:
            root = Path(env["P4_ROOT"]).resolve()
            paths = [Path(env[k]).resolve() for k in ("NAS_SOURCE_DIR", "NAS_VAULT_DIR", "NAS_STATE_DIR")]
            if len(set(paths)) != 3:
                failures.append(result(BLOCKED, "preflight", "overlapping-paths", detail="source, vault and state must be distinct"))
            if any(path == root or root not in path.parents for path in paths):
                failures.append(result(BLOCKED, "preflight", "outside-synthetic-root", detail="configured paths must be beneath P4_ROOT"))
            if any(
                item.is_symlink()
                for configured_path in paths
                if configured_path.is_dir()
                for item in configured_path.rglob("*")
            ):
                failures.append(result(BLOCKED, "preflight", "unexpected-symlink", detail="configured source, vault or state contains a symlink"))
        except (OSError, RuntimeError) as exc:
            failures.append(result(BLOCKED, "preflight", "preflight-filesystem-error", detail=str(exc)))

    for key in ("P4_BASE_REPO_DIGEST", "P4_BASE_IMAGE_ID", "P4_IMAGE_ID"):
        value = env[key]
        if value and key == "P4_BASE_REPO_DIGEST":
            if not BASE_DIGEST_RE.match(value):
                failures.append(result(BLOCKED, "preflight", "invalid-base-digest", detail="P4_BASE_REPO_DIGEST is not an image digest"))
        elif value and not IMAGE_ID_RE.match(value):
            failures.append(result(BLOCKED, "preflight", f"invalid-{key}", detail=f"{key} is not a valid image ID"))

    return failures, env


def compose(command: list[str], env: dict[str, str]) -> dict:
    started = time.perf_counter()
    process = subprocess.run(
        ["docker", "compose", "-p", env["P4_PROJECT"], *command],
        cwd=ROOT,
        env=docker_env(env),
        capture_output=True,
        text=True,
        timeout=180,
    )
    elapsed = time.perf_counter() - started
    return {"command": ["docker", "compose", "-p", env["P4_PROJECT"], *command], "returncode": process.returncode, "stdout": process.stdout, "stderr": process.stderr, "wall_seconds": round(elapsed, 6)}


def compose_run(env: dict[str, str], args: list[str], timeout: int = 180) -> dict:
    return compose(["run", "--rm", "--no-deps", "nas-indexer", *args], env)


def prepare_scenario(env: dict[str, str], category: str, name: str) -> tuple[Path, dict[str, str]]:
    root_path = Path(env["P4_ROOT"]).resolve()
    execution_root = Path(env["P4_EXECUTION_ROOT"]).resolve()
    if root_path not in execution_root.parents:
        raise ValueError("P4_EXECUTION_ROOT must be beneath P4_ROOT")
    if not category or Path(category).name != category or not name or Path(name).name != name:
        raise ValueError("scenario category and name must be single path components")
    root = execution_root / category / name
    source = root / "source"
    vault = root / "vault"
    state = root / "state"
    root.mkdir(parents=True, mode=0o700)
    source.mkdir()
    vault.mkdir()
    state.mkdir()
    vault.chmod(0o700)
    state.chmod(0o700)
    scenario_env = dict(env)
    scenario_env.update({
        "NAS_SOURCE_DIR": str(source),
        "NAS_VAULT_DIR": str(vault),
        "NAS_STATE_DIR": str(state),
    })
    return root, scenario_env


def docker_env(env: dict[str, str]) -> dict[str, str]:
    process_env = os.environ.copy()
    process_env.update({
        "P4_PROJECT": env["P4_PROJECT"],
        "P4_RUN_ID": env["P4_RUN_ID"],
        "P4_ROOT": env["P4_ROOT"],
        "NAS_SOURCE_DIR": env["NAS_SOURCE_DIR"],
        "NAS_VAULT_DIR": env["NAS_VAULT_DIR"],
        "NAS_STATE_DIR": env["NAS_STATE_DIR"],
        "NAS_INDEXER_UID": env.get("NAS_INDEXER_UID") or str(os.getuid()),
        "NAS_INDEXER_GID": env.get("NAS_INDEXER_GID") or str(os.getgid()),
    })
    return process_env


def compose_run_with_env(env: dict[str, str], args: list[str], timeout: int = 180) -> dict:
    started = time.perf_counter()
    command = ["docker", "compose", "-p", env["P4_PROJECT"], "run", "--rm", "--no-deps", "nas-indexer", *args]
    process = subprocess.run(
        command,
        cwd=ROOT,
        env=docker_env(env),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = time.perf_counter() - started
    return {
        "command": command,
        "returncode": process.returncode,
        "stdout": process.stdout,
        "stderr": process.stderr,
        "wall_seconds": round(elapsed, 6),
    }


def app_args(env: dict[str, str], extra: list[str] | None = None) -> list[str]:
    args = [
        "--source", "/source",
        "--output", "/vault",
        "--state", "/state/index.sqlite3",
    ]
    if extra:
        args.extend(extra)
    return args


def add_diagnostic(results: list[dict], evidence_dir: Path, category: str, name: str, details: dict) -> None:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    raw = evidence_dir / f"{category}-{name}.json"
    raw.write_text(json.dumps(details, indent=2, default=str) + "\n", encoding="utf-8")


def test_functional(env: dict[str, str], evidence_dir: Path) -> list[dict]:
    results: list[dict] = []
    root, scenario = prepare_scenario(env, "functional", "lifecycle")
    source, vault, state = root / "source", root / "vault", root / "state"
    db_path = state / "index.sqlite3"

    (source / "agenda.txt").write_text("Initial agenda", encoding="utf-8")
    (source / "nested").mkdir()
    (source / "nested" / "minutes.md").write_text("Nested minutes", encoding="utf-8")
    first = compose_run_with_env(scenario, app_args(scenario))
    add_diagnostic(results, evidence_dir, "functional", "initial", first)
    results.append(result(PASS if first["returncode"] == 0 else FAIL, "functional", "initial", command=first["command"], returncode=first["returncode"], wall_seconds=first["wall_seconds"]))

    unchanged = compose_run_with_env(scenario, app_args(scenario))
    note = vault / "agenda.txt.md"
    unchanged_status = PASS if unchanged["returncode"] == 0 and note.is_file() else FAIL
    results.append(result(unchanged_status, "functional", "unchanged", returncode=unchanged["returncode"], wall_seconds=unchanged["wall_seconds"]))

    (source / "agenda.txt").write_text("Modified agenda", encoding="utf-8")
    (source / "added.txt").write_text("Added document", encoding="utf-8")
    modified = compose_run_with_env(scenario, app_args(scenario))
    modified_status = PASS if modified["returncode"] == 0 and "Modified agenda" in note.read_text(encoding="utf-8") else FAIL
    results.append(result(modified_status, "functional", "modified-and-added", returncode=modified["returncode"], wall_seconds=modified["wall_seconds"]))

    (source / "agenda.txt").unlink()
    missing = compose_run_with_env(scenario, app_args(scenario, ["--confirm-mass-removal"]))
    missing_status = PASS if missing["returncode"] in (0, 1) and "source_status: \"missing\"" in note.read_text(encoding="utf-8") else FAIL
    results.append(result(missing_status, "functional", "missing-original", returncode=missing["returncode"], wall_seconds=missing["wall_seconds"]))

    (source / "agenda.txt").write_text("Restored agenda", encoding="utf-8")
    restored = compose_run_with_env(scenario, app_args(scenario))
    restored_status = PASS if restored["returncode"] == 0 and "source_status: \"present\"" in note.read_text(encoding="utf-8") else FAIL
    results.append(result(restored_status, "functional", "restored", returncode=restored["returncode"], wall_seconds=restored["wall_seconds"]))

    (vault / "unrelated.txt.md").write_text("Owner handwritten note", encoding="utf-8")
    source_before = {str(p.relative_to(source)): (p.stat().st_ino, p.stat().st_mtime_ns, digest_file(p)) for p in source.rglob("*") if p.is_file()}
    protected = compose_run_with_env(scenario, app_args(scenario))
    source_after = {str(p.relative_to(source)): (p.stat().st_ino, p.stat().st_mtime_ns, digest_file(p)) for p in source.rglob("*") if p.is_file()}
    protect_status = PASS if source_before == source_after and (vault / "unrelated.txt.md").read_text() == "Owner handwritten note" else FAIL
    results.append(result(protect_status, "functional", "source-and-unrelated-note-protection", returncode=protected["returncode"], wall_seconds=protected["wall_seconds"]))

    dry_root, dry = prepare_scenario(env, "functional", "dry-run")
    (dry_root / "source" / "dry.txt").write_text("Dry run content", encoding="utf-8")
    dry_run = compose_run_with_env(dry, app_args(dry, ["--dry-run"]))
    dry_status = PASS if dry_run["returncode"] == 0 and not (dry_root / "vault" / "dry.txt.md").exists() and not (dry_root / "state" / "index.sqlite3").exists() else FAIL
    results.append(result(dry_status, "functional", "dry-run", returncode=dry_run["returncode"], wall_seconds=dry_run["wall_seconds"]))

    policy_root, policy = prepare_scenario(env, "functional", "scope")
    (policy_root / "source" / "include.txt").write_text("Included", encoding="utf-8")
    (policy_root / "source" / "exclude.txt").write_text("Excluded", encoding="utf-8")
    policy_file = policy_root / "policy.json"
    policy_file.write_text(json.dumps({"scope": "selected", "include": ["include.txt"], "exclude": []}), encoding="utf-8")
    scoped_command = [
        "docker", "compose", "-p", policy["P4_PROJECT"], "run", "--rm", "--no-deps",
        "-v", f"{policy_file}:/config/policy.json:ro",
        "nas-indexer", *app_args(policy, ["--config", "/config/policy.json"]),
    ]
    started = time.perf_counter()
    scoped_process = subprocess.run(scoped_command, cwd=ROOT, env=docker_env(policy), capture_output=True, text=True, timeout=180)
    scoped = {"command": scoped_command, "returncode": scoped_process.returncode, "stdout": scoped_process.stdout, "stderr": scoped_process.stderr, "wall_seconds": round(time.perf_counter() - started, 6)}
    policy_status = PASS if scoped["returncode"] == 0 and (policy_root / "vault" / "include.txt.md").is_file() and not (policy_root / "vault" / "exclude.txt.md").exists() else FAIL
    results.append(result(policy_status, "functional", "scope-and-exclusions", returncode=scoped["returncode"], wall_seconds=scoped["wall_seconds"]))

    empty_root, empty = prepare_scenario(env, "functional", "empty-source")
    (empty_root / "source" / "only.txt").write_text("Before empty", encoding="utf-8")
    compose_run_with_env(empty, app_args(empty))
    (empty_root / "source" / "only.txt").unlink()
    guarded = compose_run_with_env(empty, app_args(empty))
    confirmed = compose_run_with_env(empty, app_args(empty, ["--confirm-empty"]))
    empty_status = PASS if guarded["returncode"] == 2 and confirmed["returncode"] == 0 else FAIL
    results.append(result(empty_status, "functional", "unexpected-empty-confirmation", guarded=guarded["returncode"], confirmed=confirmed["returncode"]))

    mass_root, mass = prepare_scenario(env, "functional", "mass-removal")
    for index in range(10):
        (mass_root / "source" / f"file-{index}.txt").write_text(f"file {index}", encoding="utf-8")
    compose_run_with_env(mass, app_args(mass))
    for index in range(8):
        (mass_root / "source" / f"file-{index}.txt").unlink()
    guarded = compose_run_with_env(mass, app_args(mass))
    confirmed = compose_run_with_env(mass, app_args(mass, ["--confirm-mass-removal"]))
    mass_status = PASS if guarded["returncode"] == 2 and confirmed["returncode"] == 0 else FAIL
    results.append(result(mass_status, "functional", "mass-removal-confirmation", guarded=guarded["returncode"], confirmed=confirmed["returncode"]))

    stale_root, stale = prepare_scenario(env, "functional", "stale")
    (stale_root / "source" / "bad.docx").write_bytes(b"invalid archive")
    stale_run = compose_run_with_env(stale, app_args(stale))
    stale_status = PASS if stale_run["returncode"] == 1 and (stale_root / "vault").exists() else FAIL
    results.append(result(stale_status, "functional", "stale-and-conversion-failure", returncode=stale_run["returncode"]))
    return results


def test_recovery(env: dict[str, str], evidence_dir: Path) -> list[dict]:
    results: list[dict] = []
    root, scenario = prepare_scenario(env, "recovery", "interrupted-publication")
    source, vault, state = root / "source", root / "vault", root / "state"
    (source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
    initial = compose_run_with_env(scenario, app_args(scenario))
    note = vault / "agenda.txt.md"
    db_path = state / "index.sqlite3"
    if initial["returncode"] == 0 and note.exists() and db_path.exists():
        with sqlite3.connect(db_path) as db:
            db.execute(
                "UPDATE entries SET pending_digest=digest, pending_size=note_size, "
                "digest=NULL, note_size=0, signature=NULL WHERE path='agenda.txt'"
            )
        restarted = compose_run_with_env(scenario, app_args(scenario))
        with sqlite3.connect(db_path) as db:
            digest, pending = db.execute(
                "SELECT digest, pending_digest FROM entries WHERE path='agenda.txt'"
            ).fetchone()
        status = PASS if restarted["returncode"] == 0 and digest and pending is None else FAIL
        results.append(result(status, "recovery", "interrupted-publication-restart", returncode=restarted["returncode"]))
    else:
        results.append(result(BLOCKED, "recovery", "interrupted-publication-restart", detail="initial state could not be established"))

    backup_root, backup = prepare_scenario(env, "recovery", "backup-restore")
    (backup_root / "source" / "backup.txt").write_text("Paired backup", encoding="utf-8")
    created = compose_run_with_env(backup, app_args(backup))
    raw_backup = backup_root / "paired-backup"
    if created["returncode"] == 0:
        shutil.copytree(backup_root / "vault", raw_backup / "vault")
        shutil.copytree(backup_root / "state", raw_backup / "state")
        (backup_root / "vault" / "backup.txt.md").write_text("Corrupt runtime state", encoding="utf-8")
        shutil.rmtree(backup_root / "state", ignore_errors=False)
        (backup_root / "state").mkdir(mode=0o700)
        shutil.copytree(raw_backup / "vault", backup_root / "vault", dirs_exist_ok=True)
        shutil.copytree(raw_backup / "state", backup_root / "state", dirs_exist_ok=True)
        restored = compose_run_with_env(backup, app_args(backup))
        status = PASS if restored["returncode"] == 0 else FAIL
        results.append(result(status, "recovery", "paired-backup-restore", returncode=restored["returncode"]))
    else:
        results.append(result(BLOCKED, "recovery", "paired-backup-restore", detail="initial paired state could not be established"))

    rebuild_root, rebuild = prepare_scenario(env, "recovery", "rebuild")
    (rebuild_root / "source" / "rebuild.txt").write_text("Synthetic rebuild", encoding="utf-8")
    (rebuild_root / "vault" / "unrelated.md").write_text("Unrelated owner note", encoding="utf-8")
    rebuilt = compose_run_with_env(rebuild, app_args(rebuild))
    status = PASS if rebuilt["returncode"] == 0 and (rebuild_root / "vault" / "unrelated.md").read_text() == "Unrelated owner note" else FAIL
    results.append(result(status, "recovery", "rebuild-unrelated-note", returncode=rebuilt["returncode"]))

    concurrent_root, concurrent = prepare_scenario(env, "recovery", "concurrent")
    (concurrent_root / "source" / "concurrent.txt").write_text("Concurrent synthetic scan", encoding="utf-8")
    command = ["docker", "compose", "-p", env["P4_PROJECT"], "run", "--rm", "--no-deps", "nas-indexer", *app_args(concurrent)]
    processes = [
        subprocess.Popen(command, cwd=ROOT, env=docker_env(concurrent), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(2)
    ]
    outputs = [process.communicate(timeout=180) for process in processes]
    codes = [process.returncode for process in processes]
    concurrent_status = PASS if concurrent_launch_is_valid(codes, outputs) else FAIL
    results.append(result(concurrent_status, "recovery", "concurrent-duplicate-launch", returncodes=codes))
    add_diagnostic(results, evidence_dir, "recovery", "concurrent", {"outputs": outputs, "returncodes": codes})
    return results


def test_security(env: dict[str, str], evidence_dir: Path) -> list[dict]:
    results: list[dict] = []
    root, scenario = prepare_scenario(env, "security", "filesystem")
    source = root / "source"
    vault = root / "vault"
    state = root / "state"
    (source / "regular.txt").write_text("Immutable source", encoding="utf-8")
    (source / "alias.txt").symlink_to(source / "regular.txt")
    try:
        os.mkfifo(source / "pipe.txt")
    except (AttributeError, OSError):
        pass

    before = digest_file(source / "regular.txt")
    scan = compose_run_with_env(scenario, app_args(scenario))
    after = digest_file(source / "regular.txt")
    symlink_status = PASS if scan["returncode"] in (0, 1) and before == after and not (vault / "alias.txt.md").exists() else FAIL
    results.append(result(symlink_status, "security", "source-immutability-and-symlinks", returncode=scan["returncode"]))

    write_source = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "printf blocked >/source/forbidden.txt"],
    )
    source_write_status = PASS if write_source["returncode"] != 0 else FAIL
    results.append(result(source_write_status, "security", "source-write-denial", returncode=write_source["returncode"], stderr=sanitize(write_source["stderr"])))

    write_state = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "printf allowed >/state/write-probe && rm /state/write-probe"],
    )
    state_status = PASS if write_state["returncode"] == 0 else FAIL
    results.append(result(state_status, "security", "state-writable-private-boundary", returncode=write_state["returncode"]))

    mount_check = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "set -eu; findmnt -T / -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /source -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /vault -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /state -o TARGET,SOURCE,FSTYPE,OPTIONS -n"],
    )
    mount_status = PASS if mount_check["returncode"] == 0 else BLOCKED
    results.append(result(mount_status, "security", "mount-evidence", returncode=mount_check["returncode"], stdout=sanitize(mount_check["stdout"]), stderr=sanitize(mount_check["stderr"])))

    nested_status = SKIP
    nested = root / "nested-parent"
    nested.mkdir()
    results.append(result(nested_status, "security", "nested-mounts", detail="Owner must inspect mount topology; no mount creation is permitted"))

    unrelated = vault / "unrelated.md"
    unrelated.write_text("Unrelated note", encoding="utf-8")
    conflict = compose_run_with_env(scenario, app_args(scenario))
    conflict_status = PASS if unrelated.read_text() == "Unrelated note" else FAIL
    results.append(result(conflict_status, "security", "unmanaged-and-conflict-protection", returncode=conflict["returncode"]))
    return results


def compose_with_entrypoint(env: dict[str, str], scenario: dict[str, str], entrypoint: str, args: list[str]) -> dict:
    command = [
        "docker", "compose", "-p", env["P4_PROJECT"], "run", "--rm", "--no-deps",
        "--entrypoint", entrypoint, "nas-indexer", *args,
    ]
    started = time.perf_counter()
    try:
        process = subprocess.run(
            command,
            cwd=ROOT,
            env=docker_env(scenario),
            capture_output=True,
            text=True,
            timeout=180,
        )
        elapsed = time.perf_counter() - started
        return {"command": command, "returncode": process.returncode, "stdout": process.stdout, "stderr": process.stderr, "wall_seconds": round(elapsed, 6)}
    except subprocess.TimeoutExpired as exc:
        return {"command": command, "returncode": 124, "stdout": "", "stderr": str(exc), "wall_seconds": 180, "timeout": True}


def _pdf_document(objects: list[bytes], trailer: bytes = b"") -> bytes:
    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, obj in enumerate(objects, 1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii"))
        output.extend(obj)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(b"trailer\n<< /Size " + str(len(objects) + 1).encode("ascii"))
    output.extend(b" /Root 1 0 R" + trailer + b" >>\nstartxref\n")
    output.extend(str(xref).encode("ascii"))
    output.extend(b"\n%%EOF\n")
    return bytes(output)


def minimal_pdf(text: str = "") -> bytes:
    stream = b"BT /F1 12 Tf 72 720 Td (" + text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("ascii", "replace") + b") Tj ET"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream",
    ]
    return _pdf_document(objects)


def image_only_pdf() -> bytes:
    image = b"\xff\x00\x00"
    content = b"q\n1 0 0 1 0 0 cm\n/Im1 Do\nQ\n"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] /Resources << /XObject << /Im1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>\nstream\n" + image + b"\nendstream",
        b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"endstream",
    ]
    return _pdf_document(objects)


def _rc4(key: bytes, data: bytes) -> bytes:
    state = list(range(256))
    index = 0
    for position in range(256):
        index = (index + state[position] + key[position % len(key)]) % 256
        state[position], state[index] = state[index], state[position]
    output = bytearray()
    first = second = 0
    for value in data:
        first = (first + 1) % 256
        second = (second + state[first]) % 256
        state[first], state[second] = state[second], state[first]
        output.append(value ^ state[(state[first] + state[second]) % 256])
    return bytes(output)


def encrypted_pdf() -> bytes:
    padding = bytes.fromhex(
        "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
    )
    user_password = b"synthetic-user-password"
    owner_password = b"synthetic-owner-password"
    owner_key = hashlib.md5(owner_password + padding).digest()[:5]
    owner_entry = _rc4(owner_key, (user_password + padding)[:32])
    file_id = hashlib.md5(b"phase4-synthetic-encrypted-pdf").digest()
    permissions = -4
    file_key = hashlib.md5(
        (user_password + padding)[:32]
        + owner_entry
        + struct.pack("<i", permissions)
        + file_id
    ).digest()[:5]
    user_entry = _rc4(file_key, padding)
    encryption = (
        b"<< /Filter /Standard /V 1 /Length 40 /R 2 /O <"
        + owner_entry.hex().encode("ascii")
        + b"> /U <"
        + user_entry.hex().encode("ascii")
        + b"> /P -4 >>"
    )
    plain = b"BT /F1 12 Tf 72 720 Td (Encrypted synthetic PDF) Tj ET"
    object_key = hashlib.md5(file_key + struct.pack("<I", 5)[:3] + struct.pack("<I", 0)[:2]).digest()[:10]
    encrypted_content = _rc4(object_key, plain)
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(encrypted_content)).encode("ascii") + b" >>\nstream\n" + encrypted_content + b"\nendstream",
        encryption,
    ]
    trailer = b" /ID [<" + file_id.hex().encode("ascii") + b"><" + file_id.hex().encode("ascii") + b">] /Encrypt 6 0 R"
    return _pdf_document(objects, trailer)


def test_pdf(env: dict[str, str], evidence_dir: Path) -> list[dict]:
    results: list[dict] = []
    root, scenario = prepare_scenario(env, "pdf", "matrix")
    source = root / "source"

    fixtures = {
        "searchable.pdf": minimal_pdf("Synthetic searchable PDF"),
        "image-only.pdf": image_only_pdf(),
        "corrupt.pdf": b"%PDF-1.4\nthis is intentionally corrupt\n",
        "encrypted.pdf": encrypted_pdf(),
        "oversized.pdf": minimal_pdf("Oversized") + b"\x00" * (17 * 1024 * 1024),
    }
    for name, content in fixtures.items():
        (source / name).write_bytes(content)

    scan = compose_run_with_env(scenario, app_args(scenario, ["--max-bytes", "16777216"]))
    if scan["returncode"] != 0:
        results.append(result(FAIL, "pdf", "fixture-scan", returncode=scan["returncode"], stderr=sanitize(scan["stderr"])))
    else:
        results.append(result(PASS, "pdf", "fixture-scan", returncode=scan["returncode"], wall_seconds=scan["wall_seconds"]))

    searchable_note = root / "vault" / "searchable.pdf.md"
    searchable_text = searchable_note.read_text(encoding="utf-8", errors="replace") if searchable_note.exists() else ""
    if all(marker in searchable_text for marker in (
        'extraction_status: "full-text"',
        'source_status: "present"',
        'publication_status: "published"',
        "Synthetic searchable PDF",
    )):
        results.append(result(PASS, "pdf", "searchable-extraction"))
    else:
        results.append(result(FAIL, "pdf", "searchable-extraction", detail="searchable text not observed"))

    expected_metadata = {
        "image-only.pdf": "PDF contains no extractable text",
        "corrupt.pdf": "PDF extraction failed",
        "encrypted.pdf": "PDF extraction failed",
        "oversized.pdf": "file exceeds the extraction limit",
    }
    for name, marker in expected_metadata.items():
        note = root / "vault" / f"{name}.md"
        if note.exists():
            text = note.read_text(encoding="utf-8", errors="replace")
            status = PASS if all(field in text for field in (
                'extraction_status: "metadata-only"',
                'source_status: "present"',
                'publication_status: "published"',
                marker,
            )) else FAIL
        else:
            status = FAIL
        results.append(result(status, "pdf", f"{name}-fallback", detail="Verify metadata-only status, publication, and fallback reason"))
    try:
        with sqlite3.connect(root / "state" / "index.sqlite3") as database:
            rows = {
                path: (extraction, source_status, publication)
                for path, extraction, source_status, publication in database.execute(
                    "SELECT path, extraction_status, source_status, publication_status FROM entries"
                )
            }
        expected_rows = {
            f"{name}": ("full-text" if name == "searchable.pdf" else "metadata-only", "present", "published")
            for name in fixtures
        }
        state_status = PASS if rows == expected_rows else FAIL
    except sqlite3.Error:
        state_status = FAIL
    results.append(result(state_status, "pdf", "sqlite-state", detail="All PDF fixtures must have explicit extraction and publication state"))

    timeout_root, timeout = prepare_scenario(env, "pdf", "timeout")
    timeout_script = """
from pathlib import Path
import os
import sys

fake = Path('/state/pdftotext-timeout')
pid = Path('/state/pdftotext-timeout.pid')
with os.fdopen(os.open(fake, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700), 'w') as stream:
    stream.write(
        f'#!{sys.executable}\\n'
        'import os, time\\n'
        'from pathlib import Path\\n'
        'Path("/state/pdftotext-timeout.pid").write_text(str(os.getpid()))\\n'
        'time.sleep(31)\\n'
    )
from nas_indexer.conversion import _pdf_text
try:
    _pdf_text(str(fake), b'%PDF-1.4 synthetic', 1024)
    raise SystemExit('extractor did not time out')
except ValueError as error:
    if 'timed out' not in str(error):
        raise
    child = int(pid.read_text())
    try:
        os.kill(child, 0)
    except ProcessLookupError:
        pass
    else:
        raise SystemExit('timed-out extractor still exists')
finally:
    fake.unlink(missing_ok=True)
    pid.unlink(missing_ok=True)
"""
    timeout_run = compose_with_entrypoint(timeout, timeout, "python3", ["-c", timeout_script])
    if timeout_run["returncode"] == 0:
        timeout_status = PASS
        detail = "Deterministic 30-second extractor timeout terminated the child and cleaned up its synthetic executable/PID marker"
    else:
        timeout_status = FAIL
        detail = "Deterministic 30-second extractor timeout did not terminate and clean up as required"
    results.append(result(timeout_status, "pdf", "extraction-timeout", returncode=timeout_run["returncode"], detail=detail))
    add_diagnostic(results, evidence_dir, "pdf", "matrix", {"fixtures": sorted(fixtures), "scan": scan, "timeout": timeout_run})
    return results


def test_resources(env: dict[str, str], evidence_dir: Path) -> list[dict]:
    results: list[dict] = []
    root, scenario = prepare_scenario(env, "resources", "evidence")
    (root / "source" / "benchmark.txt").write_text("Synthetic benchmark document\n", encoding="utf-8")

    identity = compose_with_entrypoint(env, scenario, "sh", ["-c", "id"])
    results.append(result(PASS if identity["returncode"] == 0 else FAIL, "resources", "effective-identity", stdout=sanitize(identity["stdout"]), stderr=sanitize(identity["stderr"])))

    group = compose_with_entrypoint(env, scenario, "sh", ["-c", "getent group 2>/dev/null | cat"])
    results.append(result(PASS if group["returncode"] == 0 else SKIP, "resources", "group-evidence", stdout=sanitize(group["stdout"]), stderr=sanitize(group["stderr"])))

    cgroup = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "set -eu; printf 'cpu='; cat /sys/fs/cgroup/cpu.max 2>/dev/null || true; printf 'memory='; cat /sys/fs/cgroup/memory.max 2>/dev/null || true; printf 'pids='; cat /sys/fs/cgroup/pids.max 2>/dev/null || true; grep -E '^(CapEff|NoNewPrivs):' /proc/self/status"],
    )
    cgroup_status = PASS if cgroup["returncode"] == 0 else BLOCKED
    results.append(result(cgroup_status, "resources", "cgroup-capability-evidence", stdout=sanitize(cgroup["stdout"]), stderr=sanitize(cgroup["stderr"])))

    network = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "set -eu; ls -1 /sys/class/net; cat /proc/1/net/dev"],
    )
    results.append(result(PASS if network["returncode"] == 0 else BLOCKED, "resources", "network-observation", stdout=sanitize(network["stdout"]), stderr=sanitize(network["stderr"])))

    image_inspect = run([
        "docker", "image", "inspect",
        "--format", "{{.Id}} {{json .RepoDigests}}",
        env["P4_IMAGE_ID"],
    ], timeout=60)
    image_status = PASS if image_inspect["returncode"] == 0 and env["P4_IMAGE_ID"] else BLOCKED
    results.append(result(image_status, "resources", "image-provenance", stdout=sanitize(image_inspect["stdout"]), stderr=sanitize(image_inspect["stderr"])))

    packages = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "set -eu; python3 -c 'import sys,sqlite3; print(sys.version); print(sqlite3.sqlite_version)' ; dpkg-query -W poppler-utils python3-minimal 2>/dev/null || true; pdftotext -v 2>&1"],
    )
    package_status = PASS if packages["returncode"] == 0 else FAIL
    results.append(result(package_status, "resources", "package-and-runtime-versions", stdout=sanitize(packages["stdout"]), stderr=sanitize(packages["stderr"])))

    mount = compose_with_entrypoint(
        env, scenario, "sh",
        ["-c", "set -eu; findmnt -T / -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /source -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /vault -o TARGET,SOURCE,FSTYPE,OPTIONS -n; findmnt -T /state -o TARGET,SOURCE,FSTYPE,OPTIONS -n"],
    )
    results.append(result(PASS if mount["returncode"] == 0 else BLOCKED, "resources", "mount-flags", stdout=sanitize(mount["stdout"]), stderr=sanitize(mount["stderr"])))

    write_probe = compose_with_entrypoint(env, scenario, "sh", ["-c", "printf probe >/source/write-probe"])
    results.append(result(PASS if write_probe["returncode"] != 0 else FAIL, "resources", "source-writability", returncode=write_probe["returncode"], stderr=sanitize(write_probe["stderr"])))

    started = time.perf_counter()
    dry = compose_run_with_env(scenario, app_args(scenario, ["--dry-run"]), timeout=180)
    dry_elapsed = time.perf_counter() - started
    normal = compose_run_with_env(scenario, app_args(scenario), timeout=180)
    normal_elapsed = time.perf_counter() - started - dry_elapsed
    app_status = PASS if dry["returncode"] == 0 and normal["returncode"] == 0 else FAIL
    results.append(result(app_status, "resources", "dry-run-and-normal-performance", dry_returncode=dry["returncode"], normal_returncode=normal["returncode"], dry_seconds=round(dry_elapsed, 6), normal_seconds=round(normal_elapsed, 6)))

    config = compose(["config", "--format", "json"], env)
    config_status = PASS if config["returncode"] == 0 else BLOCKED
    results.append(result(config_status, "resources", "effective-compose-config", stdout=sanitize(config["stdout"]), stderr=sanitize(config["stderr"])))

    add_diagnostic(results, evidence_dir, "resources", "evidence", {
        "identity": identity,
        "cgroup": cgroup,
        "network": network,
        "image": image_inspect,
        "packages": packages,
        "mount": mount,
        "dry": dry,
        "normal": normal,
        "compose": config,
    })
    return results


def verify_docker_identity(env: dict[str, str]) -> list[dict]:
    checks: list[dict] = []
    if shutil.which("docker") is None:
        return [result(BLOCKED, "preflight", "docker-unavailable", detail="Docker CLI is unavailable")]

    project_check = compose(["ps", "--all", "--format", "json"], env)
    if project_check["returncode"] != 0:
        checks.append(result(BLOCKED, "preflight", "docker-project", detail=sanitize(project_check["stderr"])))
    else:
        checks.append(result(PASS, "preflight", "docker-project"))

    config_check = compose(["config", "--format", "json"], env)
    if config_check["returncode"] != 0:
        checks.append(result(BLOCKED, "preflight", "compose-config", detail=sanitize(config_check["stderr"])))
        return checks

    try:
        config = json.loads(config_check["stdout"])
    except json.JSONDecodeError as exc:
        checks.append(result(BLOCKED, "preflight", "invalid-compose-config", detail=str(exc)))
        return checks

    services = config.get("services") if isinstance(config, dict) else None
    service = services.get("nas-indexer") if isinstance(services, dict) else None
    if not isinstance(service, dict):
        checks.append(result(BLOCKED, "preflight", "compose-service-missing",
                             detail="Effective Compose configuration has no nas-indexer service"))
        return checks

    image_reference = service.get("image")
    if image_reference is None:
        if not service.get("build"):
            checks.append(result(BLOCKED, "preflight", "compose-image-missing",
                                 detail="Effective nas-indexer service has neither an image nor a build definition"))
            return checks
        if set(services) != {"nas-indexer"}:
            checks.append(result(BLOCKED, "preflight", "compose-image-ambiguous",
                                 detail="Compose-generated images cannot be mapped unambiguously to nas-indexer"))
            return checks

        images_check = compose(["config", "--images"], env)
        if images_check["returncode"] != 0:
            checks.append(result(BLOCKED, "preflight", "compose-images",
                                 detail=sanitize(images_check["stderr"])))
            return checks
        image_references = [line.strip() for line in images_check["stdout"].splitlines() if line.strip()]
        if len(image_references) != 1:
            checks.append(result(BLOCKED, "preflight", "compose-image-resolution",
                                 detail="Compose did not return exactly one image for the sole nas-indexer service"))
            return checks
        image_reference = image_references[0]
    elif not isinstance(image_reference, str) or not image_reference.strip():
        checks.append(result(BLOCKED, "preflight", "compose-image-missing",
                             detail="Effective nas-indexer service has an invalid image reference"))
        return checks
    else:
        image_reference = image_reference.strip()

    expected_id = env["P4_IMAGE_ID"].strip()
    if not IMAGE_ID_RE.fullmatch(expected_id):
        checks.append(result(BLOCKED, "preflight", "invalid-P4_IMAGE_ID",
                             detail="P4_IMAGE_ID must be a full SHA-256 image ID"))
        return checks

    inspect_check = run([
        "docker", "image", "inspect", "--format", "{{.Id}}", image_reference,
    ], timeout=60)
    if inspect_check["returncode"] != 0:
        checks.append(result(BLOCKED, "preflight", "docker-image-inspect",
                             detail=sanitize(inspect_check["stderr"] or "local Compose image could not be inspected")))
        return checks

    inspected_ids = [line.strip() for line in inspect_check["stdout"].splitlines() if line.strip()]
    if len(inspected_ids) != 1 or not IMAGE_ID_RE.fullmatch(inspected_ids[0]):
        checks.append(result(BLOCKED, "preflight", "invalid-inspected-image-id",
                             detail="Docker did not return exactly one full immutable image ID"))
        return checks

    checks.append(result(PASS, "preflight", "docker-image-inspect"))
    expected = expected_id.removeprefix("sha256:")
    observed = inspected_ids[0].removeprefix("sha256:")
    if observed != expected:
        checks.append(result(BLOCKED, "preflight", "image-id-mismatch",
                             detail="Effective Compose service image ID does not match P4_IMAGE_ID"))
    else:
        checks.append(result(PASS, "preflight", "docker-image-identity"))
    return checks


def write_reports(
    env: dict[str, str],
    run_directory: Path,
    execution: dict,
    results: list[dict],
) -> tuple[Path, Path, Path]:
    raw_dir = run_directory / "raw"
    if raw_dir.is_symlink():
        raise ValueError("raw evidence directory may not be a symlink")
    raw_dir.mkdir(mode=0o700, exist_ok=True)
    overall, counts = overall_status(results)
    payload = {
        "generated_at": utc_now(),
        "execution": execution_record(execution),
        "p4_project": env["P4_PROJECT"],
        "p4_run_id": env["P4_RUN_ID"],
        "base_repo_digest": env["P4_BASE_REPO_DIGEST"],
        "base_image_id": env["P4_BASE_IMAGE_ID"],
        "image_id": env["P4_IMAGE_ID"],
        "counts": counts,
        "overall_status": overall,
        "results": results,
    }
    machine = run_directory / "phase4-validation-results.json"
    write_json_atomic(machine, payload)

    lines = [
        "# Phase 4 Sanitized Validation Evidence",
        "",
        f"- Generated: {payload['generated_at']}",
        f"- Execution ID: {execution['execution_id']}",
        f"- Started: {execution['started_at']}",
        f"- Completed: {execution['completed_at'] or 'incomplete'}",
        f"- Execution status: {execution['status']}",
        f"- P4_PROJECT: {sanitize(env['P4_PROJECT'])}",
        f"- P4_RUN_ID: {sanitize(env['P4_RUN_ID'])}",
        f"- P4_BASE_REPO_DIGEST: {sanitize(env['P4_BASE_REPO_DIGEST'])}",
        f"- P4_BASE_IMAGE_ID: {sanitize(env['P4_BASE_IMAGE_ID'])}",
        f"- P4_IMAGE_ID: {sanitize(env['P4_IMAGE_ID'])}",
        f"- Overall status: {payload['overall_status']}",
        "",
        "## Counts",
        "",
    ]
    for status in (PASS, FAIL, SKIP, BLOCKED):
        lines.append(f"- {status}: {counts[status]}")
    lines.extend(["", "## Results", ""])
    for item in results:
        lines.append(f"- [{item['status']}] {item['category']}: {item['name']}")
        for key in ("detail", "returncode", "returncodes", "dry_returncode", "normal_returncode", "wall_seconds", "dry_seconds", "normal_seconds"):
            if key in item:
                lines.append(f"  - {key}: {sanitize(str(item[key]))}")
    human = run_directory / "phase4-sanitized-evidence.md"
    write_text_atomic(human, "\n".join(lines) + "\n")

    write_json_atomic(raw_dir / "phase4-validation-results.json", payload)
    return machine, human, raw_dir


def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def read_latest_execution(evidence_dir: Path) -> dict | None:
    latest_path = evidence_dir / "latest-run.json"
    if latest_path.is_symlink():
        raise ValueError("latest-run.json may not be a symlink")
    if not latest_path.is_file():
        return None
    latest = json.loads(latest_path.read_text(encoding="utf-8"))
    if not isinstance(latest, dict):
        raise ValueError("latest-run.json must contain an object")
    execution_id = latest.get("execution_id")
    if not isinstance(execution_id, str) or not EXECUTION_ID_RE.fullmatch(execution_id):
        raise ValueError("latest-run.json has an invalid execution ID")
    return latest


def status_command(args: argparse.Namespace) -> int:
    del args
    env = {key: os.environ.get(key, "") for key in REQUIRED_ENV}
    try:
        root = validation_root(env["P4_ROOT"])
        evidence_dir = root / "evidence"
        lock_fd = acquire_validation_lock(evidence_dir)
    except (OSError, ValueError) as exc:
        print(f"BLOCKED: cannot access current Phase 4 status: {sanitize(str(exc))}")
        return 2
    if lock_fd is None:
        try:
            latest = read_latest_execution(evidence_dir)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"BLOCKED: active validation detected; latest execution metadata is unreadable: {sanitize(str(exc))}")
            return 2
        print(json.dumps({
            "status": "RUNNING",
            "execution_id": latest.get("execution_id") if latest else None,
            "detail": "another validation process holds the execution lock",
        }, indent=2))
        return 2

    try:
        latest = read_latest_execution(evidence_dir)
        if latest is None:
            print("BLOCKED: no current Phase 4 validation attempt exists")
            return 2

        runs_dir = evidence_dir / "runs"
        if runs_dir.is_symlink():
            raise ValueError("validation runs directory may not be a symlink")
        run_directory = runs_dir / latest["execution_id"]
        if run_directory.is_symlink():
            raise ValueError("current execution directory may not be a symlink")
        if latest.get("status") == "RUNNING":
            latest.update({
                "completed_at": utc_now(),
                "status": "INTERRUPTED",
                "overall_status": "FAIL",
                "counts": {PASS: 0, FAIL: 1, SKIP: 0, BLOCKED: 0},
            })
            interrupted = result(
                FAIL, "execution", "interrupted",
                detail="A previous validation attempt ended before completion; rerun using a fresh execution directory",
            )
            report_env = dict(env)
            report_env.update({
                "P4_PROJECT": latest.get("p4_project", report_env["P4_PROJECT"]),
                "P4_RUN_ID": latest.get("p4_run_id", report_env["P4_RUN_ID"]),
                "P4_BASE_REPO_DIGEST": latest.get("base_repo_digest", report_env["P4_BASE_REPO_DIGEST"]),
                "P4_BASE_IMAGE_ID": latest.get("base_image_id", report_env["P4_BASE_IMAGE_ID"]),
                "P4_IMAGE_ID": latest.get("image_id", report_env["P4_IMAGE_ID"]),
            })
            run_directory.mkdir(parents=True, mode=0o700, exist_ok=True)
            write_reports(report_env, run_directory, latest, [interrupted])
            write_json_atomic(run_directory / "execution.json", latest)
            latest["recovery_detail"] = interrupted["detail"]
            write_json_atomic(evidence_dir / "latest-run.json", latest)
            print(json.dumps(latest, indent=2))
            return 2

        if latest.get("status") not in ("COMPLETED", "FAILED", "PREFLIGHT_ONLY", "INTERRUPTED"):
            print("BLOCKED: latest validation attempt has an unsupported status")
            return 2
        machine = run_directory / "phase4-validation-results.json"
        human = run_directory / "phase4-sanitized-evidence.md"
        if machine.is_symlink() or human.is_symlink() or not machine.is_file() or not human.is_file():
            print(json.dumps({
                "status": latest["status"],
                "execution_id": latest["execution_id"],
                "overall_status": latest.get("overall_status"),
                "detail": latest.get("error", "current execution reports are incomplete"),
            }, indent=2))
            return 1 if latest["status"] == "FAILED" else 2
        data = json.loads(machine.read_text(encoding="utf-8"))
        if (
            data.get("execution", {}).get("execution_id") != latest["execution_id"]
            or data.get("overall_status") != latest.get("overall_status")
        ):
            print("BLOCKED: current execution report does not match latest-run.json")
            return 2
        print(json.dumps({
            "status": latest["status"],
            "execution_id": latest["execution_id"],
            "started_at": latest["started_at"],
            "completed_at": latest["completed_at"],
            "overall_status": data["overall_status"],
            "counts": data["counts"],
            "machine_report": str(machine),
            "sanitized_report": str(human),
        }, indent=2))
        if latest["status"] == "INTERRUPTED":
            return 2
        if latest["status"] == "PREFLIGHT_ONLY":
            return 3
        return 0 if data["overall_status"] == "PASS" else (
            1 if data["overall_status"] == "FAIL" else (
                3 if data["overall_status"] == "SKIP" else 2
            )
        )
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f"BLOCKED: current Phase 4 evidence is invalid or incomplete: {sanitize(str(exc))}")
        return 2
    finally:
        release_validation_lock(lock_fd)


def selected_categories(category: str) -> tuple[str, ...]:
    if category in ("all", "group6"):
        return ("functional", "recovery", "security", "pdf", "resources") if category == "all" else (
            "functional", "recovery", "security", "pdf"
        )
    if category == "group7":
        return ("resources",)
    if category in VALIDATION_CATEGORIES:
        return (category,)
    raise ValueError(f"unsupported validation category: {category}")


def run_categories(
    category: str,
    env: dict[str, str],
    raw_dir: Path,
) -> list[dict]:
    runners = {
        "functional": test_functional,
        "recovery": test_recovery,
        "security": test_security,
        "pdf": test_pdf,
        "resources": test_resources,
    }
    results: list[dict] = []
    for selected in selected_categories(category):
        try:
            results.extend(runners[selected](env, raw_dir))
        except Exception as exc:
            results.append(result(
                FAIL, selected, "unexpected-exception",
                exception_type=type(exc).__name__,
                detail=sanitize(str(exc)),
            ))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Owner-executed Phase 4 Docker validation suite")
    parser.add_argument(
        "category",
        nargs="?",
        default="all",
        choices=("all", "group6", "group7", "functional", "recovery", "security", "pdf", "resources", "status"),
    )
    parser.add_argument("--rerun", choices=VALIDATION_CATEGORIES, help="run only the selected category")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args()

    if args.category == "status":
        if args.rerun or args.preflight_only:
            parser.error("status cannot be combined with --rerun or --preflight-only")
        return status_command(args)

    try:
        failures, env = preflight()
    except Exception as exc:
        env = {key: os.environ.get(key, "") for key in REQUIRED_ENV}
        failures = [result(
            FAIL, "preflight", "unexpected-exception",
            exception_type=type(exc).__name__,
            detail=sanitize(str(exc)),
        )]
    try:
        root = validation_root(env["P4_ROOT"])
    except (KeyError, OSError, ValueError) as exc:
        print(f"BLOCKED: validation evidence cannot be safely placed: {sanitize(str(exc))}")
        return 2

    try:
        lock_fd = acquire_validation_lock(root / "evidence")
    except (OSError, ValueError) as exc:
        print(f"BLOCKED: cannot acquire validation lock: {sanitize(str(exc))}")
        return 2
    if lock_fd is None:
        print("BLOCKED: another Phase 4 validation attempt is already active")
        return 2

    execution: dict | None = None
    run_directory: Path | None = None
    execution_env = dict(env)
    results = list(failures)
    final_status = "COMPLETED"
    try:
        requested_category = args.rerun or args.category
        execution, run_directory = begin_execution(root, requested_category, env)
        execution_env["P4_EXECUTION_ROOT"] = str(root / execution["scenario_directory"])
        raw_dir = run_directory / "raw"
        raw_dir.mkdir(mode=0o700)

        preflight_blocked = any(item["status"] in (FAIL, BLOCKED) for item in failures)
        if preflight_blocked:
            pass
        elif args.preflight_only:
            results.append(result(PASS, "preflight", "synthetic-environment"))
            results.append(result(SKIP, "execution", "validation-suite", detail="Preflight-only request; test categories were not run"))
            final_status = "PREFLIGHT_ONLY"
        else:
            try:
                identity_checks = verify_docker_identity(env)
            except Exception as exc:
                results.append(result(
                    FAIL, "preflight", "unexpected-exception",
                    exception_type=type(exc).__name__,
                    detail=sanitize(str(exc)),
                ))
                final_status = "FAILED"
            else:
                results.extend(identity_checks)
                if not any(item["status"] == BLOCKED for item in identity_checks):
                    results.extend(run_categories(requested_category, execution_env, raw_dir))

        overall, counts = complete_execution(root, run_directory, env, execution, final_status, results)
        machine = run_directory / "phase4-validation-results.json"
        human = run_directory / "phase4-sanitized-evidence.md"
        print(json.dumps({
            "status": final_status,
            "execution_id": execution["execution_id"],
            "overall_status": overall,
            "counts": counts,
            "machine_report": str(machine),
            "sanitized_report": str(human),
        }, indent=2))
        if args.preflight_only and not preflight_blocked:
            return 0
        if counts[FAIL]:
            return 1
        if counts[BLOCKED]:
            return 2
        if counts[SKIP]:
            return 3
        return 0
    except KeyboardInterrupt:
        if execution is None or run_directory is None:
            print("INTERRUPTED: validation stopped before an execution record could be created")
            return 130
        results.append(result(
            FAIL, "execution", "interrupted",
            detail="Validation was interrupted; previous evidence is preserved",
        ))
        try:
            complete_execution(root, run_directory, env, execution, "INTERRUPTED", results)
        except Exception as exc:
            print(f"INTERRUPTED: evidence finalization failed: {sanitize(str(exc))}")
        return 130
    except Exception as exc:
        if execution is None or run_directory is None:
            print(f"FAIL: validation execution could not be initialized: {sanitize(str(exc))}")
            return 1
        results.append(result(
            FAIL, "execution", "unexpected-exception",
            exception_type=type(exc).__name__,
            detail=sanitize(str(exc)),
        ))
        try:
            complete_execution(root, run_directory, env, execution, "FAILED", results)
        except Exception as report_exc:
            print(f"FAIL: validation failed and evidence finalization also failed: {sanitize(str(report_exc))}")
        else:
            print(f"FAIL: unexpected validation exception: {sanitize(str(exc))}")
        return 1
    finally:
        release_validation_lock(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())
