import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile


ROOT = Path(__file__).resolve().parents[1]


class IndexerTests(unittest.TestCase):
    def setUp(self):
        workspace = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        self.source = workspace / "source"
        self.output = workspace / "vault"
        self.state = workspace / "state" / "index.sqlite3"
        self.source.mkdir()
        self.output.mkdir()
        self.state.parent.mkdir()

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

        self.run_indexer()
        self.assertEqual(note.read_bytes(), generated)
        original.unlink()
        self.run_indexer()
        self.assertEqual(note.read_bytes(), generated)
        with sqlite3.connect(self.state) as db:
            statuses = dict(db.execute("SELECT path, status FROM entries"))
        self.assertEqual(statuses, {"agenda.txt": "missing"})

        original.write_text("Agenda recovered from a snapshot", encoding="utf-8")
        self.run_indexer()
        self.assertIn("Agenda recovered from a snapshot", note.read_text(encoding="utf-8"))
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

        self.run_indexer(expected=1)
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


if __name__ == "__main__":
    unittest.main()
