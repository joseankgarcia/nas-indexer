import os
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

import nas_indexer.index as index
import nas_indexer.conversion as conversion
from nas_indexer.conversion import convert


ROOT = Path(__file__).resolve().parents[1]


class IndexerTests(unittest.TestCase):
    def setUp(self):
        workspace = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        self.source = workspace / "source"
        self.output = workspace / "vault"
        self.state = workspace / "state" / "index.sqlite3"
        self.source.mkdir()
        self.output.mkdir()
        self.output.chmod(0o700)
        self.state.parent.mkdir()
        self.state.parent.chmod(0o700)

    def run_indexer(self, *args, output=None, expected=0):
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "nas_indexer",
                "--source",
                str(self.source),
                "--output",
                str(self.output if output is None else output),
                "--state",
                str(self.state),
                *args,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_hierarchy_unchanged_and_changed(self):
        originals = self.source / "Department" / "Archive"
        originals.mkdir(parents=True)
        original = originals / "agenda.txt"
        original.write_text("First agenda", encoding="utf-8")
        (originals / "agenda.md").write_text("Other agenda", encoding="utf-8")
        note = self.output / "Department" / "Archive" / "agenda.txt.md"
        other_note = self.output / "Department" / "Archive" / "agenda.md.md"

        self.run_indexer()
        self.assertIn("First agenda", note.read_text(encoding="utf-8"))
        self.assertIn("Other agenda", other_note.read_text(encoding="utf-8"))
        before = note.stat()
        self.run_indexer()
        after = note.stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))

        original.write_text("Revised and expanded agenda", encoding="utf-8")
        self.run_indexer()
        self.assertIn("Revised and expanded agenda", note.read_text(encoding="utf-8"))
        self.assertEqual(original.read_text(encoding="utf-8"), "Revised and expanded agenda")

    def test_recreates_missing_note_and_retains_note_for_missing_source(self):
        original = self.source / "agenda.txt"
        original.write_text("Synthetic agenda", encoding="utf-8")
        note = self.output / "agenda.txt.md"
        self.run_indexer()
        generated = note.read_bytes()
        note.unlink()

        self.run_indexer("--confirm-empty")
        self.assertEqual(note.read_bytes(), generated)
        original.unlink()
        self.run_indexer("--confirm-empty")
        missing = note.read_text(encoding="utf-8")
        self.assertIn("Synthetic agenda", missing)
        self.assertIn('source_status: "missing"', missing)
        self.assertIn("> **Source missing:**", missing)
        missing_stat = note.stat()
        self.run_indexer("--confirm-empty")
        self.assertEqual(note.stat().st_ino, missing_stat.st_ino)
        self.assertEqual(note.stat().st_mtime_ns, missing_stat.st_mtime_ns)
        with sqlite3.connect(self.state) as db:
            statuses = dict(db.execute("SELECT path, status FROM entries"))
        self.assertEqual(statuses, {"agenda.txt": "missing"})

        original.write_text("Agenda recovered from a snapshot", encoding="utf-8")
        self.run_indexer()
        restored = note.read_text(encoding="utf-8")
        self.assertIn("Agenda recovered from a snapshot", restored)
        self.assertIn('source_status: "present"', restored)
        self.assertNotIn("> **Source missing:**", restored)
        with sqlite3.connect(self.state) as db:
            statuses = dict(db.execute("SELECT path, status FROM entries"))
        self.assertEqual(statuses, {"agenda.txt": "active"})

    def test_skips_source_symlinks_and_non_regular_files(self):
        original = self.source / "agenda.txt"
        original.write_text("Synthetic agenda", encoding="utf-8")
        (self.source / "alias.txt").symlink_to(original)
        (self.source / "directory-alias").symlink_to(self.source, target_is_directory=True)
        os.mkfifo(self.source / "fifo.txt")

        self.run_indexer()
        self.assertEqual(sorted(p.name for p in self.output.glob("*.md")), ["agenda.txt.md"])
        self.assertFalse((self.output / "directory-alias").exists())

    def test_keeps_unmanaged_note_and_indexes_other_files(self):
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        (self.source / "minutes.txt").write_text("Synthetic minutes", encoding="utf-8")
        note = self.output / "agenda.txt.md"
        note.write_text("Handwritten note", encoding="utf-8")

        self.run_indexer(expected=1)
        self.assertEqual(note.read_text(encoding="utf-8"), "Handwritten note")
        self.assertIn("Synthetic minutes", (self.output / "minutes.txt.md").read_text(encoding="utf-8"))

    def test_preserves_edits_to_a_managed_note(self):
        source = self.source / "agenda.txt"
        source.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        note = self.output / "agenda.txt.md"
        edited = note.read_text(encoding="utf-8").replace("Synthetic agenda", "Annotated agenda")
        note.write_text(edited, encoding="utf-8")
        source.write_text("Revised agenda", encoding="utf-8")

        self.run_indexer(expected=1)
        self.assertEqual(note.read_text(encoding="utf-8"), edited)

    def test_reports_missing_sources_when_another_file_fails_conversion(self):
        original = self.source / "agenda.txt"
        original.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        original.unlink()
        (self.source / "corrupt.docx").write_bytes(b"invalid archive")

        self.run_indexer("--confirm-mass-removal", expected=1)
        self.assertTrue((self.output / "agenda.txt.md").is_file())
        with sqlite3.connect(self.state) as db:
            self.assertEqual(db.execute("SELECT status FROM entries WHERE path='agenda.txt'").fetchone(), ("missing",))

    def test_recovers_after_note_publication_before_state_commit(self):
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        note = self.output / "agenda.txt.md"
        inode = note.stat().st_ino
        generated = note.read_bytes()
        with sqlite3.connect(self.state) as db:
            db.execute(
                """UPDATE entries SET pending_digest=digest, pending_size=note_size,
                   digest=NULL, note_size=0, signature=NULL WHERE path='agenda.txt'"""
            )

        self.run_indexer()
        self.assertEqual(note.stat().st_ino, inode)
        self.assertEqual(note.read_bytes(), generated)
        with sqlite3.connect(self.state) as db:
            digest, pending = db.execute(
                "SELECT digest, pending_digest FROM entries WHERE path='agenda.txt'"
            ).fetchone()
        self.assertTrue(digest)
        self.assertIsNone(pending)

    def test_refuses_output_inside_source(self):
        nested_output = self.source / "vault"
        nested_output.mkdir()
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")

        self.run_indexer(output=nested_output, expected=2)
        self.assertEqual(list(nested_output.iterdir()), [])

    def test_discovery_rejects_same_device_nested_mount_identity(self):
        nested = self.source / "nested"
        nested.mkdir()
        (nested / "external.txt").write_text("external", encoding="utf-8")
        policy = {"mode": "all", "include": [], "exclude": [], "patterns": [], "extensions": [], "classes": []}
        source_fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(index, "_mount_id", side_effect=[41, 41, 42]), self.assertRaisesRegex(ValueError, "unapproved nested mount"):
                index._discover(source_fd, policy)
        finally:
            os.close(source_fd)

    def test_discovery_fails_closed_when_mount_identity_is_unavailable(self):
        policy = {"mode": "all", "include": [], "exclude": [], "patterns": [], "extensions": [], "classes": []}
        source_fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with patch.object(index, "_mount_id", return_value=None), self.assertRaisesRegex(ValueError, "mount identity is unavailable"):
                index._discover(source_fd, policy)
        finally:
            os.close(source_fd)

    def test_refuses_symlink_in_configured_output_path(self):
        alias = self.source.parent / "alias"
        alias.symlink_to(self.source.parent, target_is_directory=True)
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")

        self.run_indexer(output=alias / self.output.name, expected=2)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_never_writes_through_symlinked_vault_directory(self):
        folder = self.source / "Department"
        folder.mkdir()
        (folder / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        (self.source / "minutes.txt").write_text("Synthetic minutes", encoding="utf-8")
        unrelated = self.source.parent / "unrelated"
        unrelated.mkdir()
        (self.output / "Department").symlink_to(unrelated, target_is_directory=True)

        self.run_indexer(expected=1)
        self.assertEqual(list(unrelated.iterdir()), [])
        self.assertTrue((self.output / "minutes.txt.md").is_file())

    def test_large_and_unsupported_files_get_notes_without_content(self):
        text = "Synthetic large document"
        binary = "Synthetic unsupported document"
        (self.source / "large.txt").write_text(text, encoding="utf-8")
        (self.source / "archive.bin").write_text(binary, encoding="utf-8")

        self.run_indexer("--max-bytes", "20")
        self.assertNotIn(text, (self.output / "large.txt.md").read_text(encoding="utf-8"))
        self.assertNotIn(binary, (self.output / "archive.bin.md").read_text(encoding="utf-8"))

    def test_pdf_extraction_failures_and_empty_text_are_metadata_only(self):
        cases = (
            ("failed", ValueError("PDF text extraction failed"), "PDF extraction failed"),
            ("timed-out", ValueError("PDF text extraction timed out"), "PDF extraction failed"),
        )
        for name, error, marker in cases:
            with self.subTest(name=name), patch.object(conversion, "pdf_executable", return_value="/usr/bin/pdftotext"), patch.object(conversion, "_pdf_text", side_effect=error):
                classification, body = convert(f"{name}.pdf", io.BytesIO(b"%PDF-1.4 synthetic"), 1024)
            self.assertEqual(classification, "pdf")
            self.assertIn("Metadata only", body)
            self.assertIn(marker, body)

        with patch.object(conversion, "pdf_executable", return_value="/usr/bin/pdftotext"), patch.object(conversion, "_pdf_text", return_value="\n"):
            classification, body = convert("image-only.pdf", io.BytesIO(b"%PDF-1.4 synthetic"), 1024)
        self.assertEqual(classification, "pdf")
        self.assertIn("PDF contains no extractable text", body)

    def test_pdf_extraction_timeout_terminates_and_closes_process(self):
        read_fd, write_fd = os.pipe()

        class HangingProcess:
            def __init__(self):
                self.stdout = os.fdopen(read_fd, "rb")
                self.killed = False
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc_value, traceback):
                self.stdout.close()
                self.closed = True

            def poll(self):
                return -9 if self.killed else None

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                return -9 if self.killed else None

        process = HangingProcess()
        try:
            with patch.object(conversion, "PDF_TIMEOUT_SECONDS", 0.01), patch.object(conversion.subprocess, "Popen", return_value=process):
                with self.assertRaisesRegex(ValueError, "timed out"):
                    conversion._pdf_text("/usr/bin/pdftotext", b"%PDF-1.4 synthetic", 1024)
            self.assertTrue(process.killed)
            self.assertTrue(process.closed)
            self.assertIsNotNone(process.poll())
        finally:
            os.close(write_fd)

    def test_extracts_docx_and_isolates_invalid_documents(self):
        namespace = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        document = (
            f'<w:document xmlns:w="{namespace}"><w:body>'
            '<w:p><w:r><w:t>Synthetic Word agenda</w:t></w:r></w:p>'
            '</w:body></w:document>'
        )
        with zipfile.ZipFile(self.source / "valid.docx", "w") as archive:
            archive.writestr("word/document.xml", document)
        with zipfile.ZipFile(self.source / "doctype.docx", "w") as archive:
            declaration = '<!DOCTYPE doc [<!ENTITY synth "Synthetic entity">]>'
            archive.writestr("word/document.xml", declaration + document)
        (self.source / "corrupt.docx").write_bytes(b"invalid archive")

        self.run_indexer(expected=1)
        note = self.output / "valid.docx.md"
        self.assertIn("Synthetic Word agenda", note.read_text(encoding="utf-8"))
        self.assertFalse((self.output / "doctype.docx.md").exists())
        self.assertFalse((self.output / "corrupt.docx.md").exists())

    def test_keeps_source_markdown_inside_literal_fence(self):
        source_markdown = "```\n~~~\n![[other-note]]"
        (self.source / "agenda.md").write_text(source_markdown, encoding="utf-8")

        self.run_indexer()
        note = (self.output / "agenda.md.md").read_text(encoding="utf-8")
        fence, *body, close_fence = note.rstrip().splitlines()[-5:]
        self.assertIn(fence, ("~~~~", "````"))
        self.assertEqual(fence, close_fence)
        self.assertEqual("\n".join(body), source_markdown)

    def test_unexpected_empty_source_requires_confirmation(self):
        source = self.source / "agenda.txt"
        source.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        source.unlink()
        self.run_indexer(expected=2)
        with sqlite3.connect(self.state) as db:
            self.assertEqual(db.execute("SELECT status FROM entries WHERE path='agenda.txt'").fetchone(), ("active",))
        self.run_indexer("--confirm-empty")
        with sqlite3.connect(self.state) as db:
            self.assertEqual(db.execute("SELECT status FROM entries WHERE path='agenda.txt'").fetchone(), ("missing",))

    def test_missing_publication_hash_matches_sqlite(self):
        source = self.source / "agenda.txt"
        source.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        source.unlink()
        self.run_indexer("--confirm-empty")
        note = self.output / "agenda.txt.md"
        import hashlib
        digest = hashlib.sha256(note.read_bytes()).hexdigest()
        with sqlite3.connect(self.state) as db:
            stored = db.execute("SELECT digest, source_status, publication_status FROM entries WHERE path='agenda.txt'").fetchone()
        self.assertEqual(stored, (digest, "missing", "retained"))

    def test_repairs_stale_missing_state_without_note_metadata(self):
        source = self.source / "assignment.txt"
        source.write_text("Previously extracted assignment", encoding="utf-8")
        self.run_indexer()
        note = self.output / "assignment.txt.md"
        original = note.read_bytes()
        with sqlite3.connect(self.state) as db:
            db.execute("UPDATE entries SET status='missing', source_status='missing'")
        source.unlink()
        self.run_indexer("--confirm-empty", "--confirm-mass-removal")
        repaired = note.read_text(encoding="utf-8")
        self.assertIn("Previously extracted assignment", repaired)
        self.assertIn('source_status: "missing"', repaired)
        self.assertIn("> **Source missing:**", repaired)
        self.assertNotEqual(note.read_bytes(), original)
        import hashlib
        with sqlite3.connect(self.state) as db:
            digest, status, source_status = db.execute("SELECT digest, status, source_status FROM entries").fetchone()
        self.assertEqual(digest, hashlib.sha256(note.read_bytes()).hexdigest())
        self.assertEqual((status, source_status), ("missing", "missing"))
        repaired_stat = note.stat()
        self.run_indexer("--confirm-empty", "--confirm-mass-removal")
        self.assertEqual((note.stat().st_ino, note.stat().st_mtime_ns), (repaired_stat.st_ino, repaired_stat.st_mtime_ns))
        source.write_text("Restored assignment", encoding="utf-8")
        self.run_indexer()
        restored = note.read_text(encoding="utf-8")
        self.assertIn("Restored assignment", restored)
        self.assertIn('source_status: "present"', restored)
        self.assertNotIn("> **Source missing:**", restored)

    def test_manually_edited_note_is_not_rewritten_when_source_missing(self):
        source = self.source / "agenda.txt"
        source.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        note = self.output / "agenda.txt.md"
        note.write_text(note.read_text(encoding="utf-8") + "\nManual annotation\n", encoding="utf-8")
        source.unlink()
        self.run_indexer("--confirm-empty")
        self.assertIn("Manual annotation", note.read_text(encoding="utf-8"))
        self.assertNotIn("> **Source missing:**", note.read_text(encoding="utf-8"))
        with sqlite3.connect(self.state) as db:
            self.assertEqual(db.execute("SELECT source_status, publication_status FROM entries WHERE path='agenda.txt'").fetchone(), ("missing", "conflict"))

    def test_unavailable_source_does_not_mark_entries_missing(self):
        source = self.source / "agenda.txt"
        source.write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        result = subprocess.run([sys.executable, "-B", "-m", "nas_indexer", "--source", str(self.source / "unavailable"), "--output", str(self.output), "--state", str(self.state)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        with sqlite3.connect(self.state) as db:
            self.assertEqual(db.execute("SELECT source_status FROM entries WHERE path='agenda.txt'").fetchone(), ("present",))

    def test_expected_source_identity_mismatch_fails_before_state_changes(self):
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-B", "-m", "nas_indexer", "--source", str(self.source),
             "--output", str(self.output), "--state", str(self.state),
             "--expected-source-identity", "0:0"],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("source identity does not match", result.stderr)
        self.assertFalse(self.state.exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_dry_run_does_not_create_state_or_vault_notes(self):
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer("--dry-run")
        self.assertFalse(self.state.exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_selected_scope_and_exclusions_are_explicit(self):
        (self.source / "keep").mkdir()
        (self.source / "skip").mkdir()
        (self.source / "keep" / "agenda.txt").write_text("Keep", encoding="utf-8")
        (self.source / "skip" / "agenda.txt").write_text("Skip", encoding="utf-8")
        config = self.source.parent / "policy.json"
        config.write_text(json.dumps({"scope": "selected", "include": ["keep"], "exclude": ["keep/ignored"]}), encoding="utf-8")
        self.run_indexer("--config", str(config))
        self.assertTrue((self.output / "keep" / "agenda.txt.md").exists())
        self.assertFalse((self.output / "skip" / "agenda.txt.md").exists())

    def test_selected_scope_empty_include_fails_closed_without_state(self):
        (self.source / "Public.txt").write_text("Public", encoding="utf-8")
        config = self.source.parent / "empty.json"
        config.write_text(json.dumps({"scope": "selected", "include": [], "exclude": []}), encoding="utf-8")
        self.run_indexer("--config", str(config), expected=2)
        self.assertFalse(self.state.exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_selected_scope_missing_include_fails_closed(self):
        config = self.source.parent / "missing-include.json"
        config.write_text(json.dumps({"scope": "selected"}), encoding="utf-8")
        self.run_indexer("--config", str(config), expected=2)
        self.assertFalse(self.state.exists())

    def test_selected_scope_invalid_inclusion_values_fail_closed(self):
        for value in ["/outside", "../outside", 7, ""]:
            config = self.source.parent / "invalid-include.json"
            config.write_text(json.dumps({"scope": "selected", "include": [value]}), encoding="utf-8")
            self.run_indexer("--config", str(config), expected=2)
        self.assertFalse(self.state.exists())

    def test_single_and_multiple_directory_selection(self):
        for directory in ("One", "Two"):
            (self.source / directory).mkdir()
            (self.source / directory / "note.txt").write_text(directory, encoding="utf-8")
        config = self.source.parent / "selected.json"
        config.write_text(json.dumps({"scope": "selected", "include": ["One"]}), encoding="utf-8")
        self.run_indexer("--config", str(config))
        self.assertTrue((self.output / "One" / "note.txt.md").exists())
        self.assertFalse((self.output / "Two" / "note.txt.md").exists())
        config.write_text(json.dumps({"scope": "selected", "include": ["One", "Two"]}), encoding="utf-8")
        self.run_indexer("--config", str(config))
        self.assertTrue((self.output / "Two" / "note.txt.md").exists())

    def test_exclusions_override_selected_inclusions(self):
        (self.source / "Private").mkdir()
        (self.source / "Private" / "secret.txt").write_text("Secret", encoding="utf-8")
        config = self.source.parent / "exclude.json"
        config.write_text(json.dumps({"scope": "selected", "include": ["Private"], "exclude": ["Private"]}), encoding="utf-8")
        self.run_indexer("--config", str(config))
        self.assertFalse((self.output / "Private" / "secret.txt.md").exists())

    def test_disabled_indexing_never_falls_back_to_all(self):
        (self.source / "Private").mkdir()
        (self.source / "Private" / "secret.txt").write_text("Secret", encoding="utf-8")
        config = self.source.parent / "none.json"
        config.write_text(json.dumps({"scope": "none"}), encoding="utf-8")
        self.run_indexer("--config", str(config))
        self.assertTrue(self.state.exists())
        self.assertEqual(list(self.output.iterdir()), [])

    def test_invalid_scope_value_preserves_existing_state_and_vault(self):
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer()
        note = self.output / "agenda.txt.md"
        note_bytes, state_bytes = note.read_bytes(), self.state.read_bytes()
        config = self.source.parent / "invalid-scope.json"
        config.write_text(json.dumps({"scope": "everything", "include": []}), encoding="utf-8")
        self.run_indexer("--config", str(config), expected=2)
        self.assertEqual(note.read_bytes(), note_bytes)
        self.assertEqual(self.state.read_bytes(), state_bytes)

    def test_state_permissions_are_fail_closed(self):
        self.state.parent.chmod(0o755)
        (self.source / "agenda.txt").write_text("Synthetic agenda", encoding="utf-8")
        self.run_indexer(expected=2)

    def test_docx_member_budget_is_enforced(self):
        payload = io.BytesIO()
        with zipfile.ZipFile(payload, "w") as archive:
            archive.writestr("word/document.xml", "<w:document xmlns:w='http://schemas.openxmlformats.org/wordprocessingml/2006/main'><w:body/></w:document>")
            for index in range(2048):
                archive.writestr(f"word/extra-{index}.xml", "x")
        with self.assertRaises(ValueError):
            convert("oversized.docx", io.BytesIO(payload.getvalue()), 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
