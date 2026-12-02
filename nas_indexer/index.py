"""Fail-closed filesystem reconciliation and crash-recoverable publication."""

from collections import Counter
from contextlib import ExitStack, closing, contextmanager
import fnmatch
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from uuid import uuid4

from .conversion import CLASS_BY_EXTENSION, convert, pdf_executable

DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
NOTE_VERSION = 2
MAX_EXTRACTION_BYTES = 64 * 1024 * 1024
MASS_REMOVAL_THRESHOLD = 0.20
SCHEMA_VERSION = 2


def normalized_path(value: str | Path) -> Path:
    raw = os.path.abspath(os.fspath(value))
    if raw.startswith("//"): raw = "/" + raw.lstrip("/")
    return Path(os.path.normpath(raw))


@contextmanager
def directory(path, *, parent=None, flags=DIRECTORY):
    fd = os.open(path, flags, dir_fd=parent)
    try: yield fd
    finally: os.close(fd)


@contextmanager
def configured_directory(path):
    with ExitStack() as stack:
        traversal_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = stack.enter_context(directory(path.anchor, flags=traversal_flags))
        for part in path.parts[1:]: fd = stack.enter_context(directory(part, parent=fd, flags=traversal_flags))
        yield stack.enter_context(directory(".", parent=fd))


@contextmanager
def relative_directory(root_fd, parts):
    with ExitStack() as stack:
        fd = root_fd
        for part in parts: fd = stack.enter_context(directory(part, parent=fd))
        yield fd


@contextmanager
def note_directory(root_fd, parts):
    with ExitStack() as stack:
        fd = root_fd
        for part in parts:
            try: os.mkdir(part, dir_fd=fd)
            except FileExistsError: pass
            else: os.fsync(fd)
            fd = stack.enter_context(directory(part, parent=fd))
        yield fd


def note_name(name, directory_fd):
    encoded = os.fsencode(name); limit = os.fpathconf(directory_fd, "PC_NAME_MAX")
    if len(encoded) + 3 <= limit: return name + ".md"
    suffix = "-" + hashlib.sha256(encoded).hexdigest() + ".md"
    return encoded[:max(0, limit - len(suffix))].decode("utf-8", errors="ignore") + suffix


def current_digest(fd, name, limit):
    try: opened = os.open(name, READ_FILE, dir_fd=fd)
    except FileNotFoundError: return None
    with os.fdopen(opened, "rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size > limit: return ""
        digest = hashlib.sha256(); remaining = limit + 1
        while remaining:
            block = file.read(min(remaining, 128 * 1024))
            if not block: return digest.hexdigest()
            digest.update(block); remaining -= len(block)
    return ""


def publish(fd, name, data, previous_exists):
    temporary = ".nas-indexer-" + uuid4().hex
    opened = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640, dir_fd=fd)
    try:
        with os.fdopen(opened, "wb") as file: file.write(data); file.flush(); os.fsync(file.fileno())
        if previous_exists: os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        else: os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        try: os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError: pass
    os.fsync(fd)


def fingerprint(metadata): return metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_ino


def _metadata(path, classification, extraction, source_status="present", publication="published"):
    fields = {
        "source_path": str(path), "source_name": path.name, "source_extension": path.suffix.lower(),
        "classification": classification, "extraction_status": extraction,
        "source_status": source_status, "publication_status": publication,
    }
    return "---\n" + "".join(f"{key}: {json.dumps(value, ensure_ascii=False)}\n" for key, value in fields.items()) + "---\n\n"


def process(db, source_fd, output_fd, relative, filename, info, run_id, max_bytes, policy):
    path = str(relative); row = db.execute("SELECT * FROM entries WHERE path = ?", (path,)).fetchone()
    pdf_backend = pdf_executable() if relative.suffix.lower() == ".pdf" else None
    signature = json.dumps((*fingerprint(info), max_bytes, NOTE_VERSION, pdf_backend, policy["version"]))
    with note_directory(output_fd, relative.parts[:-1]) as fd:
        name = note_name(filename, fd); limit = max(row["note_size"], row["pending_size"]) if row else 0
        actual = current_digest(fd, name, limit)
        if actual is not None:
            if not row or actual not in (row["digest"], row["pending_digest"]): raise ValueError("generated note path is occupied, linked, or edited")
            if row["signature"] == signature and actual == row["digest"] and not row["pending_digest"] and row["source_status"] == "present":
                with db: db.execute("UPDATE entries SET seen=?, status='active', source_status='present', publication_status='published' WHERE path=?", (run_id, path))
                return "unchanged"
        with relative_directory(source_fd, relative.parts[:-1]) as source_dir:
            opened = os.open(filename, READ_FILE, dir_fd=source_dir)
            with os.fdopen(opened, "rb") as source:
                initial = os.fstat(source.fileno())
                if not stat.S_ISREG(initial.st_mode) or fingerprint(initial) != fingerprint(info): raise ValueError("source changed before conversion")
                classification, body = convert(filename, source, max_bytes)
                if fingerprint(os.fstat(source.fileno())) != fingerprint(info): raise ValueError("source changed during conversion")
            if fingerprint(os.stat(filename, dir_fd=source_dir, follow_symlinks=False)) != fingerprint(info): raise ValueError("source was replaced during conversion")
        data = (_metadata(relative, classification, "full-text" if not body.startswith("*Metadata only") else "metadata-only") + body.rstrip() + "\n").encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        if current_digest(fd, name, limit) != actual: raise ValueError("generated note changed during conversion")
        with db:
            db.execute("""INSERT INTO entries(path,seen,signature,digest,note_size,pending_digest,pending_size,status,source_status,extraction_status,publication_status,output_path)
                VALUES (?,?,?,?,?,?,?,'active','present',?,'published',?) ON CONFLICT(path) DO UPDATE SET seen=excluded.seen,signature=excluded.signature,digest=excluded.digest,note_size=excluded.note_size,pending_digest=excluded.pending_digest,pending_size=excluded.pending_size,status='active',source_status='present',extraction_status=excluded.extraction_status,publication_status='published',output_path=excluded.output_path""", (path, run_id, signature, digest, len(data), actual, limit, "full-text" if not body.startswith("*Metadata only") else "metadata-only", str(relative.with_name(name))))
        if digest != actual: publish(fd, name, data, actual is not None)
        elif row and row["pending_digest"]: os.fsync(fd)
        with db: db.execute("UPDATE entries SET pending_digest=NULL,pending_size=0,status='active',publication_status='published' WHERE path=?", (path,))
    return "updated"


def _missing_note_bytes(raw):
    """Return an updated managed note, or None when it is already current."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("managed note is not valid UTF-8")
    if 'source_status: "missing"' in text and "> **Source missing:**" in text:
        return None
    if 'source_status: "present"' not in text:
        raise ValueError("managed note metadata is not recognizable")
    text = text.replace('source_status: "present"', 'source_status: "missing"', 1)
    warning = "> **Source missing:** The original document is not currently present in the authoritative source. The last-known-good extracted content is retained.\n\n"
    marker = "---\n\n"
    if warning not in text:
        boundary = text.find(marker)
        if boundary < 0:
            raise ValueError("managed note frontmatter is not recognizable")
        boundary += len(marker)
        text = text[:boundary] + warning + text[boundary:]
    return text.encode("utf-8")


def mark_missing(db, output_fd, row, run_id):
    """Retain last-known-good content while atomically publishing missing metadata."""
    path = Path(row["path"])
    with note_directory(output_fd, path.parts[:-1]) as fd:
        name = note_name(path.name, fd)
        limit = max(row["note_size"], row["pending_size"])
        actual = current_digest(fd, name, limit)
        if actual is None:
            with db:
                db.execute("UPDATE entries SET seen=?, status='missing', source_status='missing', extraction_status='not-attempted', publication_status='retained' WHERE path=?", (run_id, row["path"]))
            return
        if actual not in (row["digest"], row["pending_digest"]):
            with db:
                db.execute("UPDATE entries SET seen=?, status='missing', source_status='missing', extraction_status='not-attempted', publication_status='conflict' WHERE path=?", (run_id, row["path"]))
            return
        with os.fdopen(os.open(name, READ_FILE, dir_fd=fd), "rb") as file:
            raw = file.read(max(limit, 1) + 1)
        data = _missing_note_bytes(raw)
        if data is None:
            with db:
                db.execute("UPDATE entries SET seen=?, status='missing', source_status='missing', extraction_status='not-attempted', publication_status='retained' WHERE path=?", (run_id, row["path"]))
            return
        digest = hashlib.sha256(data).hexdigest()
        with db:
            db.execute("UPDATE entries SET seen=?, pending_digest=?, pending_size=?, source_status='missing', extraction_status='not-attempted', publication_status='pending' WHERE path=?", (run_id, digest, len(data), row["path"]))
        if current_digest(fd, name, limit) != actual:
            raise ValueError("generated note changed during missing-source publication")
        publish(fd, name, data, True)
        with db:
            db.execute("UPDATE entries SET digest=?, note_size=?, pending_digest=NULL, pending_size=0, status='missing', source_status='missing', extraction_status='not-attempted', publication_status='retained' WHERE path=?", (digest, len(data), row["path"]))


def _row_matches_policy(row, policy):
    try:
        return json.loads(row["signature"])[-1] == policy["version"]
    except (TypeError, ValueError, IndexError, json.JSONDecodeError):
        return False


def _policy(config):
    config = {} if config is None else config
    if not isinstance(config, dict): raise ValueError("indexing configuration must be a JSON object")
    mode = config.get("scope", "all")
    if mode not in {"all", "selected", "none"}: raise ValueError("scope must be all, selected, or none")
    if mode == "selected":
        if "include" not in config or not isinstance(config["include"], list) or not config["include"]:
            raise ValueError("selected scope requires a non-empty include list")
    elif "include" in config:
        raise ValueError("include is valid only with selected scope")
    raw_include = config.get("include", [])
    raw_exclude = config.get("exclude", [])
    if not isinstance(raw_include, list): raise ValueError("include must be a list")
    if not isinstance(raw_exclude, list): raise ValueError("exclude must be a list")
    if not all(isinstance(item, str) and item.strip() for item in raw_include + raw_exclude):
        raise ValueError("scope paths must be non-empty strings")
    selected = [str(Path(x)) for x in raw_include]
    excluded = [str(Path(x)) for x in raw_exclude]
    return {"version": json.dumps(config, sort_keys=True), "mode": mode, "include": selected, "exclude": excluded, "patterns": config.get("filename_patterns", []), "extensions": [str(x).lower() for x in config.get("extensions", [])], "classes": config.get("classifications", [])}


def _validate_policy(policy):
    for item in policy["include"] + policy["exclude"]:
        candidate = Path(item)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise ValueError("scope paths must remain inside the source root")
    if any(not item.startswith(".") or "/" in item or "\\" in item for item in policy["extensions"]):
        raise ValueError("scope extensions must be simple dotted extensions")
    if any(item not in set(CLASS_BY_EXTENSION.values()) | {"other"} for item in policy["classes"]):
        raise ValueError("scope contains an unknown document classification")
    if not all(isinstance(item, str) for item in policy["patterns"]):
        raise ValueError("filename patterns must be strings")


def _eligible(relative, policy):
    path = Path(relative); text = str(path)
    if policy["mode"] == "none": return False
    if policy["include"] and not any(text == item or text.startswith(item.rstrip("/") + "/") for item in policy["include"]): return False
    if any(text == item or text.startswith(item.rstrip("/") + "/") for item in policy["exclude"]): return False
    if policy["patterns"] and not any(fnmatch.fnmatch(path.name, pattern) for pattern in policy["patterns"]): return False
    if policy["extensions"] and path.suffix.lower() not in policy["extensions"]: return False
    if policy["classes"] and CLASS_BY_EXTENSION.get(path.suffix.lower(), "other") not in policy["classes"]: return False
    return True


def _mount_id(fd):
    """Return Linux's descriptor mount ID, or None when it is not observable."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
            for line in info:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _discover(source_fd, policy):
    found = []; incomplete = False; counts = Counter()
    source_mount_id = _mount_id(source_fd)
    if source_mount_id is None:
        raise ValueError("source mount identity is unavailable; refusing traversal")
    def onerror(exc):
        nonlocal incomplete; incomplete = True; counts["errors"] += 1; print(f"scan: traversal error: {exc!s}", file=sys.stderr)
    for root, directories, files, fd in os.fwalk(".", dir_fd=source_fd, onerror=onerror):
        if os.fstat(fd).st_dev != os.fstat(source_fd).st_dev:
            raise ValueError("unapproved nested mount detected below source root")
        mount_id = _mount_id(fd)
        if mount_id is None:
            raise ValueError("nested mount identity is unavailable; refusing traversal")
        if mount_id != source_mount_id:
            raise ValueError("unapproved nested mount detected below source root")
        directories[:] = sorted(name for name in directories if name not in {".obsidian", ".trash", ".git"} and not os.path.islink(os.path.join(root, name)))
        for name in sorted(files):
            relative = Path(root, name)
            try: info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError as exc: onerror(exc); continue
            if not stat.S_ISREG(info.st_mode) or not _eligible(relative, policy): counts["skipped"] += 1; continue
            try: str(relative).encode("utf-8")
            except UnicodeEncodeError: counts["errors"] += 1; continue
            found.append((relative, name, info))
    return found, incomplete, counts


def _schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS entries (path TEXT PRIMARY KEY, seen TEXT NOT NULL, signature TEXT, digest TEXT, note_size INTEGER NOT NULL DEFAULT 0, pending_digest TEXT, pending_size INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', source_status TEXT NOT NULL DEFAULT 'present', extraction_status TEXT NOT NULL DEFAULT 'unknown', publication_status TEXT NOT NULL DEFAULT 'unknown', output_path TEXT)")
    version = db.execute("SELECT value FROM settings WHERE name='schema_version'").fetchone()
    if version is None: db.execute("INSERT INTO settings VALUES ('schema_version', ?)", (str(SCHEMA_VERSION),))
    elif version[0] != str(SCHEMA_VERSION): raise ValueError(f"incompatible state schema: {version[0]} (expected {SCHEMA_VERSION})")


def scan(source, output, state, max_bytes, *, config=None, dry_run=False, expected_identity=None, confirm_empty=False, confirm_mass_removal=False):
    if not 1 <= max_bytes <= MAX_EXTRACTION_BYTES: raise ValueError("max-bytes must be between 1 byte and 64 MiB")
    source, output, state = normalized_path(source), normalized_path(output), normalized_path(state)
    roots = (source, output, state.parent)
    if any(a.is_relative_to(b) for i, a in enumerate(roots) for j, b in enumerate(roots) if i != j): raise ValueError("source, output, and state directory must be disjoint")
    policy = _policy(config)
    _validate_policy(policy)
    with configured_directory(source) as source_fd, configured_directory(output) as output_fd, configured_directory(state.parent) as state_fd:
        source_stat = os.fstat(source_fd); identity = f"{source_stat.st_dev}:{source_stat.st_ino}"
        if expected_identity and expected_identity != identity: raise ValueError("source identity does not match the configured expectation")
        identities = {(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in (source_fd, output_fd, state_fd)}
        if len(identities) != 3: raise ValueError("source, output, and state directories must be distinct")
        if (os.stat(state.parent).st_mode & 0o077): raise ValueError("state directory must be private (mode 0700 or stricter)")
        if os.stat(output).st_mode & 0o022: raise ValueError("vault directory must not be group/world writable")
        fcntl.flock(output_fd, fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(state_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in (state.name, state.name + "-journal", state.name + "-wal", state.name + "-shm"):
            try: info = os.stat(name, dir_fd=state_fd, follow_symlinks=False)
            except FileNotFoundError: continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1: raise ValueError("SQLite database and sidecars must be regular, single-link files")
        found, incomplete, counts = _discover(source_fd, policy)
        if dry_run:
            print(f"dry-run files={len(found)} skipped={counts['skipped']} errors={counts['errors']} scope={policy['mode']}"); return 0
        with closing(sqlite3.connect(f"/proc/self/fd/{state_fd}/{state.name}")) as db:
            db.row_factory = sqlite3.Row; db.execute("PRAGMA foreign_keys=ON"); _schema(db)
            locations = json.dumps([str(source), str(output)]); stored = db.execute("SELECT value FROM settings WHERE name='locations'").fetchone()
            if stored is None: db.execute("INSERT INTO settings VALUES ('locations', ?)", (locations,))
            elif stored[0] != locations: raise ValueError("state database is bound to another source or output path")
            old_identity = db.execute("SELECT value FROM settings WHERE name='source_identity'").fetchone()
            if old_identity is None: db.execute("INSERT INTO settings VALUES ('source_identity', ?)", (identity,))
            elif old_identity[0] != identity: raise ValueError("source identity changed; controlled reconfiguration is required")
            active_rows = [row for row in db.execute("SELECT * FROM entries WHERE status IN ('active','stale','conflict')") if _row_matches_policy(row, policy)]
            missing_rows = [row for row in db.execute("SELECT * FROM entries WHERE status='missing'") if _row_matches_policy(row, policy)]
            active = {row["path"] for row in active_rows}
            tracked = active | {row["path"] for row in missing_rows}
            discovered = {str(item[0]) for item in found}; removed = active - discovered
            if not incomplete and tracked and not discovered and not confirm_empty: raise ValueError("source inventory is unexpectedly empty; administrator confirmation required")
            if not incomplete and active and removed and len(removed) / len(active) >= MASS_REMOVAL_THRESHOLD and not confirm_mass_removal and not (not discovered and confirm_empty):
                raise ValueError("unexpected mass removal; administrator confirmation required")
            run_id = uuid4().hex
            for relative, filename, info in found:
                try:
                    with relative_directory(source_fd, relative.parts[:-1]) as parent: result = process(db, source_fd, output_fd, relative, filename, info, run_id, max_bytes, policy)
                    counts[result] += 1
                except (OSError, ValueError, sqlite3.Error) as exc:
                    counts["errors"] += 1; print(f"{str(relative)!r}: {str(exc)!r}", file=sys.stderr)
                    with db:
                        if db.execute("SELECT 1 FROM entries WHERE path=?", (str(relative),)).fetchone(): db.execute("UPDATE entries SET seen=?, status='stale', source_status='present', extraction_status='failed', publication_status='retained' WHERE path=?", (run_id, str(relative)))
            if (os.fstat(source_fd).st_dev, os.fstat(source_fd).st_ino) != (source_stat.st_dev, source_stat.st_ino): raise ValueError("source identity changed during indexing")
            if not incomplete:
                for row in active_rows + missing_rows:
                    # active_rows is a snapshot taken before processing. Use
                    # the completed inventory, not its stale `seen` value;
                    # otherwise every successfully processed row could be
                    # incorrectly reconciled as missing.
                    if row["path"] not in discovered:
                        mark_missing(db, output_fd, row, run_id)
            counts["missing"] = db.execute("SELECT count(*) FROM entries WHERE status='missing'").fetchone()[0]
            print(" ".join(f"{key}={counts[key]}" for key in ("updated", "unchanged", "missing", "skipped", "errors")))
            return int(bool(counts["errors"]))
