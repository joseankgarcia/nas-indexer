"""Filesystem reconciliation and crash-recoverable note publication."""

from collections import Counter
from contextlib import ExitStack, closing, contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
from uuid import uuid4

from .conversion import convert, pdf_executable


DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
NOTE_VERSION = 1


@contextmanager
def directory(path, *, parent=None, flags=DIRECTORY):
    fd = os.open(path, flags, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def configured_directory(path):
    with ExitStack() as stack:
        # Ancestors may grant traversal without granting directory listings.
        traversal_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = stack.enter_context(directory(path.anchor, flags=traversal_flags))
        for part in path.parts[1:]:
            fd = stack.enter_context(directory(part, parent=fd, flags=traversal_flags))
        yield stack.enter_context(directory(".", parent=fd))


@contextmanager
def note_directory(root_fd, parts):
    with ExitStack() as stack:
        fd = root_fd
        for part in parts:
            try:
                os.mkdir(part, dir_fd=fd)
            except FileExistsError:
                pass
            else:
                os.fsync(fd)
            fd = stack.enter_context(directory(part, parent=fd))
        yield fd


def note_name(name, directory_fd):
    encoded = os.fsencode(name)
    limit = os.fpathconf(directory_fd, "PC_NAME_MAX")
    if len(encoded) + 3 <= limit:
        return name + ".md"
    suffix = "-" + hashlib.sha256(encoded).hexdigest() + ".md"
    prefix = encoded[:max(0, limit - len(suffix))].decode("utf-8", errors="ignore")
    return prefix + suffix


def current_digest(fd, name, limit):
    try:
        opened = os.open(name, READ_FILE, dir_fd=fd)
    except FileNotFoundError:
        return None
    with os.fdopen(opened, "rb") as file:
        metadata = os.fstat(file.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            return ""
        digest = hashlib.sha256()
        remaining = limit + 1
        while remaining:
            block = file.read(min(remaining, 128 * 1024))
            if not block:
                return digest.hexdigest()
            digest.update(block)
            remaining -= len(block)
        return ""


def publish(fd, name, data, previous_exists):
    temporary = ".nas-indexer-" + uuid4().hex
    opened = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640, dir_fd=fd)
    try:
        with os.fdopen(opened, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        if previous_exists:
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    finally:
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass
    os.fsync(fd)


def fingerprint(metadata):
    return metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns, metadata.st_ino


def process(db, source_fd, output_fd, relative, filename, info, run_id, max_bytes):
    path = str(relative)
    pdf_backend = pdf_executable() if relative.suffix.lower() == ".pdf" else None
    signature = json.dumps((*fingerprint(info), max_bytes, NOTE_VERSION, pdf_backend))
    row = db.execute("SELECT * FROM entries WHERE path = ?", (path,)).fetchone()
    with note_directory(output_fd, relative.parts[:-1]) as fd:
        name = note_name(filename, fd)
        limit = max(row["note_size"], row["pending_size"]) if row else 0
        actual = current_digest(fd, name, limit)
        if actual is not None:
            if not row or actual not in (row["digest"], row["pending_digest"]):
                raise ValueError("generated note path is occupied or the note was edited")
            if row["signature"] == signature and actual == row["digest"] and not row["pending_digest"]:
                with db:
                    db.execute("UPDATE entries SET seen=?, status='active' WHERE path=?", (run_id, path))
                return "unchanged"

        opened = os.open(filename, READ_FILE, dir_fd=source_fd)
        with os.fdopen(opened, "rb") as source:
            initial = os.fstat(source.fileno())
            if not stat.S_ISREG(initial.st_mode) or fingerprint(initial) != fingerprint(info):
                raise ValueError("source changed before conversion")
            classification, body = convert(filename, source, max_bytes)
            if fingerprint(os.fstat(source.fileno())) != fingerprint(info):
                raise ValueError("source changed during conversion")
        if fingerprint(os.stat(filename, dir_fd=source_fd, follow_symlinks=False)) != fingerprint(info):
            raise ValueError("source was replaced during conversion")

        data = (
            "---\n"
            f"source_path: {json.dumps(path, ensure_ascii=False)}\n"
            f"classification: {json.dumps(classification)}\n"
            "---\n\n"
            f"{body.rstrip()}\n"
        ).encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        if current_digest(fd, name, limit) != actual:
            raise ValueError("generated note changed during conversion")
        # Keep both acceptable digests until publication is durable. This also
        # recovers runs interrupted between the filesystem and database writes.
        with db:
            db.execute(
                """INSERT INTO entries(path, seen, pending_digest, pending_size)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(path) DO UPDATE SET seen=excluded.seen,
                       digest=?, note_size=?, pending_digest=excluded.pending_digest,
                       pending_size=excluded.pending_size""",
                (path, run_id, digest, len(data), actual, limit),
            )
        if digest != actual:
            publish(fd, name, data, actual is not None)
        elif row and row["pending_digest"]:
            os.fsync(fd)
        with db:
            db.execute(
                """UPDATE entries SET signature=?, digest=?, note_size=?,
                   pending_digest=NULL, pending_size=0, status='active' WHERE path=?""",
                (signature, digest, len(data), path),
            )
        return "updated"


def scan(source, output, state, max_bytes):
    source, output, state = (Path(os.path.abspath(path)) for path in (source, output, state))
    roots = (source, output, state.parent)
    if any(a.is_relative_to(b) for i, a in enumerate(roots) for j, b in enumerate(roots) if i != j):
        raise ValueError("source, output, and state directory must be disjoint")
    with (
        configured_directory(source) as source_fd,
        configured_directory(output) as output_fd,
        configured_directory(state.parent) as state_fd,
    ):
        identities = {(os.fstat(fd).st_dev, os.fstat(fd).st_ino) for fd in (source_fd, output_fd, state_fd)}
        if len(identities) != 3:
            raise ValueError("configured directories refer to the same filesystem directory")
        fcntl.flock(output_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(state_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for name in (state.name, state.name + "-journal", state.name + "-wal", state.name + "-shm"):
            try:
                info = os.stat(name, dir_fd=state_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("SQLite database and sidecars must be regular, single-link files")
        with closing(sqlite3.connect(f"/proc/self/fd/{state_fd}/{state.name}")) as db:
            db.row_factory = sqlite3.Row
            db.executescript("""
                CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS entries (
                    path TEXT PRIMARY KEY, seen TEXT NOT NULL, signature TEXT, digest TEXT,
                    note_size INTEGER NOT NULL DEFAULT 0, pending_digest TEXT,
                    pending_size INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active'
                );
            """)
            locations = json.dumps([str(source), str(output)])
            with db:
                db.execute("INSERT OR IGNORE INTO settings VALUES ('locations', ?)", (locations,))
                if db.execute("SELECT value FROM settings WHERE name='locations'").fetchone()[0] != locations:
                    raise ValueError("state database is bound to another source or output path")
            return reconcile(db, source_fd, output_fd, max_bytes)


def reconcile(db, source_fd, output_fd, max_bytes):
    run_id = uuid4().hex
    counts = Counter()
    traversal_incomplete = False

    def traversal_error(exc):
        nonlocal traversal_incomplete
        traversal_incomplete = True
        counts["errors"] += 1
        print(f"scan: {str(exc)!r}", file=sys.stderr)

    for root, directories, files, fd in os.fwalk(".", dir_fd=source_fd, onerror=traversal_error):
        directories[:] = sorted(name for name in directories if name not in {".obsidian", ".trash", ".git"})
        for name in sorted(files):
            relative = Path(root, name)
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except OSError as exc:
                traversal_error(exc)
                continue
            if not stat.S_ISREG(info.st_mode):
                counts["skipped"] += 1
                continue
            try:
                # SQLite text and portable Markdown paths require Unicode filenames.
                str(relative).encode("utf-8")
            except UnicodeEncodeError:
                counts["errors"] += 1
                print(f"{str(relative)!r}: filename is not valid UTF-8", file=sys.stderr)
                continue
            try:
                result = process(db, fd, output_fd, relative, name, info, run_id, max_bytes)
            except (OSError, ValueError) as exc:
                counts["errors"] += 1
                print(f"{str(relative)!r}: {str(exc)!r}", file=sys.stderr)
                with db:
                    db.execute("UPDATE entries SET seen=?, status='active' WHERE path=?", (run_id, str(relative)))
            else:
                counts[result] += 1
    if not traversal_incomplete:
        with db:
            db.execute("UPDATE entries SET status='missing' WHERE seen<>? AND status='active'", (run_id,))
    counts["missing"] = db.execute("SELECT count(*) FROM entries WHERE status='missing'").fetchone()[0]
    print(" ".join(f"{key}={counts[key]}" for key in ("updated", "unchanged", "missing", "skipped", "errors")))
    return int(bool(counts["errors"]))
