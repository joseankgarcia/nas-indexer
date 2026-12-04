from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import phase5_validate


class Phase5PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(dir=phase5_validate.ROOT, prefix=".phase5-synthetic."))
        self.source = self.root / "source"
        self.output = self.root / "output"
        self.state = self.root / "state"
        for path in (self.source, self.output, self.state):
            path.mkdir()
        self.output.chmod(0o700)
        self.state.chmod(0o700)

    def tearDown(self) -> None:
        for path in sorted(self.root.rglob("*"), reverse=True):
            if path.is_symlink() or not path.is_dir():
                path.unlink()
            else:
                path.rmdir()
        self.root.rmdir()

    def test_preflight_accepts_expected_synthetic_identity(self) -> None:
        result = phase5_validate.preflight(
            self.source,
            self.output,
            self.state,
            expected_identity=phase5_validate.identity(self.source),
        )
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["source_output_state_disjoint"])

    def test_preflight_rejects_identity_mismatch(self) -> None:
        with self.assertRaisesRegex(ValueError, "identity"):
            phase5_validate.preflight(self.source, self.output, self.state, expected_identity="0:0")

    def test_exactly_approved_mnt_source_is_allowed(self) -> None:
        source = self.root / "mnt" / "test"
        source.mkdir(parents=True)
        result = phase5_validate.preflight(
            source,
            self.output,
            self.state,
            expected_identity=phase5_validate.identity(source),
            approved_pilot_source=source,
        )
        self.assertEqual(result["status"], "PASS")

    def test_unapproved_restricted_path_is_rejected(self) -> None:
        source = self.root / "mnt" / "other"
        source.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "production or infrastructure"):
            phase5_validate.preflight(source, self.output, self.state)

    def test_parent_child_overlap_is_rejected(self) -> None:
        child = self.source / "vault"
        child.mkdir()
        with self.assertRaisesRegex(ValueError, "disjoint"):
            phase5_validate.preflight(self.source, child, self.state)

    def test_symlink_alias_is_rejected(self) -> None:
        alias = self.root / "source-alias"
        alias.symlink_to(self.source, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            phase5_validate.preflight(alias, self.output, self.state)


if __name__ == "__main__":
    unittest.main()
