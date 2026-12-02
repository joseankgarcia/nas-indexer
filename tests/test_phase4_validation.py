import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from contextlib import ExitStack
from unittest.mock import patch

from scripts import phase4_validate as phase4


ROOT = Path(__file__).resolve().parents[1]


class Phase4ValidationTests(unittest.TestCase):
    def setUp(self):
        self.previous = os.environ.copy()

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.previous)

    def configured_environment(self, base):
        base = Path(base)
        run_id = "20261201t000000z"
        root = base / f".phase4-synthetic.{run_id}"
        source = root / "source"
        vault = root / "vault"
        state = root / "state"
        for path in (source, vault, state):
            path.mkdir(parents=True, exist_ok=True)
        digest = "python@sha256:" + ("a" * 64)
        image = "sha256:" + ("b" * 64)
        environment = {
            "P4_PROJECT": f"nas-indexer-phase4-{run_id}",
            "P4_RUN_ID": run_id,
            "P4_ROOT": str(root),
            "P4_BASE_REPO_DIGEST": digest,
            "P4_BASE_IMAGE_ID": image,
            "P4_IMAGE_ID": image,
            "NAS_SOURCE_DIR": str(source),
            "NAS_VAULT_DIR": str(vault),
            "NAS_STATE_DIR": str(state),
        }
        for key, value in environment.items():
            os.environ[key] = value
        return environment

    def run_main_with_mocked_categories(self, env, argv, failing_category=None):
        calls = []

        def category_runner(category):
            def run(current_env, raw_dir):
                calls.append(category)
                if category == failing_category:
                    raise RuntimeError(f"failure in {category} under {current_env['P4_ROOT']}")
                scenario_root, _ = phase4.prepare_scenario(current_env, category, "repeatability")
                (scenario_root / "source" / "nested").mkdir()
                return [phase4.result(phase4.PASS, category, "synthetic-runner")]
            return run

        with ExitStack() as stack:
            stack.enter_context(patch.object(sys, "argv", argv))
            stack.enter_context(patch.object(phase4, "preflight", return_value=([], env)))
            stack.enter_context(patch.object(
                phase4, "verify_docker_identity",
                return_value=[phase4.result(phase4.PASS, "preflight", "identity")],
            ))
            stack.enter_context(patch("builtins.print"))
            for category in phase4.VALIDATION_CATEGORIES:
                stack.enter_context(patch.object(
                    phase4, f"test_{category}", side_effect=category_runner(category),
                ))
            exit_code = phase4.main()
        return exit_code, calls

    def test_preflight_accepts_lowercase_synthetic_environment(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            failures, returned = phase4.preflight()
            self.assertEqual(failures, [])
            self.assertEqual(returned["P4_PROJECT"], env["P4_PROJECT"])

    def test_preflight_rejects_uppercase_project(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["P4_PROJECT"] = "NAS-INDEXER-PHASE4-UNIT"
            failures, _ = phase4.preflight()
            self.assertTrue(any(item["name"] == "invalid-project" for item in failures))

    def test_legacy_uppercase_run_id_is_normalized_and_project_recovered(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["P4_RUN_ID"] = "20261201T180000Z-123"
            os.environ["P4_PROJECT"] = "NAS-INDEXER-PHASE4-20261201T180000Z-123"
            os.environ["P4_ROOT"] = str(Path(temporary) / ".phase4-synthetic.20261201t180000z-123")
            reconciled, diagnostics = phase4.reconcile_session_identity({
                key: os.environ.get(key, "") for key in phase4.REQUIRED_ENV
            })
            self.assertEqual(reconciled["P4_RUN_ID"], "20261201t180000z-123")
            self.assertTrue(any(item["name"] == "legacy-run-id-normalized" for item in diagnostics))
            self.assertEqual(reconciled["P4_PROJECT"], "nas-indexer-phase4-20261201t180000z-123")

    def test_recover_run_id_and_project_from_existing_root(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["P4_RUN_ID"] = ""
            os.environ["P4_PROJECT"] = ""
            os.environ["P4_ROOT"] = str(Path(temporary) / ".phase4-synthetic.20261201t180000z-123")
            reconciled, diagnostics = phase4.reconcile_session_identity({
                key: os.environ.get(key, "") for key in phase4.REQUIRED_ENV
            })
            self.assertEqual(reconciled["P4_RUN_ID"], "20261201t180000z-123")
            self.assertEqual(reconciled["P4_PROJECT"], "nas-indexer-phase4-20261201t180000z-123")
            self.assertTrue(any(item["name"] == "recovered-run-id" for item in diagnostics))
            self.assertTrue(any(item["name"] == "recovered-project" for item in diagnostics))

    def test_project_root_and_run_id_mismatch_is_blocked(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["P4_RUN_ID"] = "20261201t180000z-123"
            os.environ["P4_PROJECT"] = "nas-indexer-phase4-different"
            os.environ["P4_ROOT"] = str(Path(temporary) / ".phase4-synthetic.20261201t180000z-123")
            reconciled, diagnostics = phase4.reconcile_session_identity({
                key: os.environ.get(key, "") for key in phase4.REQUIRED_ENV
            })
            self.assertTrue(any(item["name"] == "project-run-id-mismatch" for item in diagnostics))

    def test_full_sha256_identifiers_are_required(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["P4_BASE_REPO_DIGEST"] = "python@sha256:" + ("a" * 63)
            os.environ["P4_BASE_IMAGE_ID"] = "sha256:" + ("b" * 63)
            os.environ["P4_IMAGE_ID"] = ("c" * 63)
            failures, _ = phase4.preflight()
            names = {item["name"] for item in failures}
            self.assertIn("invalid-base-digest", names)
            self.assertIn("invalid-P4_BASE_IMAGE_ID", names)
            self.assertIn("invalid-P4_IMAGE_ID", names)

    def test_full_sha256_identifiers_are_accepted(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            failures, _ = phase4.preflight()
            names = {item["name"] for item in failures}
            self.assertFalse(names & {"invalid-base-digest", "invalid-P4_BASE_IMAGE_ID", "invalid-P4_IMAGE_ID"})

    def test_docker_identity_resolves_owner_build_only_image_without_containers(self):
        project = "nas-indexer-phase4-20261201t232824z-2111225"
        image_reference = "nas-indexer-phase4-20261201t232824z-2111225-nas-indexer"
        effective_config = {
            "name": project,
            "services": {
                "nas-indexer": {
                    "image": None,
                    "build": {"context": str(ROOT), "dockerfile": "Dockerfile"},
                },
            },
        }
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            env["P4_PROJECT"] = project
            with (
                patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                patch.object(phase4, "compose", side_effect=[
                    {"returncode": 0, "stdout": "[]", "stderr": ""},
                    {
                        "returncode": 0,
                        "stdout": json.dumps(effective_config),
                        "stderr": "",
                    },
                    {
                        "returncode": 0,
                        "stdout": image_reference + "\n",
                        "stderr": "",
                    },
                ]) as compose,
                patch.object(phase4, "run", return_value={
                    "returncode": 0, "stdout": env["P4_IMAGE_ID"], "stderr": "",
                }) as inspect,
            ):
                checks = phase4.verify_docker_identity(env)

            names = {item["name"]: item["status"] for item in checks}
            self.assertEqual(names["docker-project"], phase4.PASS)
            self.assertEqual(names["docker-image-inspect"], phase4.PASS)
            self.assertEqual(names["docker-image-identity"], phase4.PASS)
            self.assertEqual(compose.call_args_list[0].args[0], ["ps", "--all", "--format", "json"])
            self.assertEqual(compose.call_args_list[1].args[0], ["config", "--format", "json"])
            self.assertEqual(compose.call_args_list[2].args[0], ["config", "--images"])
            self.assertEqual(
                inspect.call_args.args[0],
                ["docker", "image", "inspect", "--format", "{{.Id}}", image_reference],
            )

    def test_docker_identity_keeps_explicit_service_image_resolution(self):
        image_reference = "nas-indexer:phase4-test"
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            with (
                patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                patch.object(phase4, "compose", side_effect=[
                    {"returncode": 0, "stdout": "[]", "stderr": ""},
                    {
                        "returncode": 0,
                        "stdout": json.dumps({"services": {"nas-indexer": {"image": image_reference}}}),
                        "stderr": "",
                    },
                ]) as compose,
                patch.object(phase4, "run", return_value={
                    "returncode": 0, "stdout": env["P4_IMAGE_ID"], "stderr": "",
                }) as inspect,
            ):
                checks = phase4.verify_docker_identity(env)

            self.assertIn(
                ("docker-image-identity", phase4.PASS),
                {(item["name"], item["status"]) for item in checks},
            )
            self.assertEqual(compose.call_count, 2)
            self.assertEqual(inspect.call_args.args[0][-1], image_reference)

    def test_docker_identity_rejects_full_id_mismatch_with_matching_prefix(self):
        image_reference = "nas-indexer:phase4-test"
        observed_id = "sha256:" + ("b" * 12) + ("c" * 52)
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            with (
                patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                patch.object(phase4, "compose", side_effect=[
                    {"returncode": 0, "stdout": "[]", "stderr": ""},
                    {
                        "returncode": 0,
                        "stdout": json.dumps({"services": {"nas-indexer": {"image": image_reference}}}),
                        "stderr": "",
                    },
                ]),
                patch.object(phase4, "run", return_value={
                    "returncode": 0, "stdout": observed_id, "stderr": "",
                }),
            ):
                checks = phase4.verify_docker_identity(env)

            self.assertIn(
                ("image-id-mismatch", phase4.BLOCKED),
                {(item["name"], item["status"]) for item in checks},
            )

    def test_docker_identity_blocks_missing_service_or_image(self):
        cases = (
            ({"services": {}}, "compose-service-missing"),
            ({"services": {"nas-indexer": {}}}, "compose-image-missing"),
        )
        for effective_config, expected_name in cases:
            with self.subTest(expected_name=expected_name):
                with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
                    env = self.configured_environment(temporary)
                    with (
                        patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                        patch.object(phase4, "compose", side_effect=[
                            {"returncode": 0, "stdout": "[]", "stderr": ""},
                            {
                                "returncode": 0,
                                "stdout": json.dumps(effective_config),
                                "stderr": "",
                            },
                        ]),
                        patch.object(phase4, "run") as inspect,
                    ):
                        checks = phase4.verify_docker_identity(env)

                    self.assertIn(
                        (expected_name, phase4.BLOCKED),
                        {(item["name"], item["status"]) for item in checks},
                    )
                    inspect.assert_not_called()

    def test_docker_identity_blocks_ambiguous_generated_image_mapping(self):
        effective_config = {
            "services": {
                "nas-indexer": {"image": None, "build": {"context": str(ROOT)}},
                "helper": {"image": "helper:latest"},
            },
        }
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            with (
                patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                patch.object(phase4, "compose", side_effect=[
                    {"returncode": 0, "stdout": "[]", "stderr": ""},
                    {"returncode": 0, "stdout": json.dumps(effective_config), "stderr": ""},
                ]) as compose,
                patch.object(phase4, "run") as inspect,
            ):
                checks = phase4.verify_docker_identity(env)

            self.assertIn(
                ("compose-image-ambiguous", phase4.BLOCKED),
                {(item["name"], item["status"]) for item in checks},
            )
            self.assertEqual(compose.call_count, 2)
            inspect.assert_not_called()

    def test_docker_identity_blocks_missing_or_multiple_generated_images(self):
        effective_config = {
            "services": {
                "nas-indexer": {
                    "image": None,
                    "build": {"context": str(ROOT), "dockerfile": "Dockerfile"},
                },
            },
        }
        for output in ("", "image-a\nimage-b\n"):
            with self.subTest(output=output):
                with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
                    env = self.configured_environment(temporary)
                    with (
                        patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                        patch.object(phase4, "compose", side_effect=[
                            {"returncode": 0, "stdout": "[]", "stderr": ""},
                            {"returncode": 0, "stdout": json.dumps(effective_config), "stderr": ""},
                            {"returncode": 0, "stdout": output, "stderr": ""},
                        ]),
                        patch.object(phase4, "run") as inspect,
                    ):
                        checks = phase4.verify_docker_identity(env)

                    self.assertIn(
                        ("compose-image-resolution", phase4.BLOCKED),
                        {(item["name"], item["status"]) for item in checks},
                    )
                    inspect.assert_not_called()

    def test_docker_identity_blocks_unavailable_local_image(self):
        image_reference = "nas-indexer:missing"
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            with (
                patch.object(phase4.shutil, "which", return_value="/usr/bin/docker"),
                patch.object(phase4, "compose", side_effect=[
                    {"returncode": 0, "stdout": "[]", "stderr": ""},
                    {
                        "returncode": 0,
                        "stdout": json.dumps({"services": {"nas-indexer": {"image": image_reference}}}),
                        "stderr": "",
                    },
                ]),
                patch.object(phase4, "run", return_value={
                    "returncode": 1, "stdout": "", "stderr": "No such image",
                }) as inspect,
            ):
                checks = phase4.verify_docker_identity(env)

            self.assertIn(
                ("docker-image-inspect", phase4.BLOCKED),
                {(item["name"], item["status"]) for item in checks},
            )
            self.assertEqual(inspect.call_args.args[0][-1], image_reference)

    def test_preflight_rejects_unsafe_outside_workspace_path(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            os.environ["NAS_SOURCE_DIR"] = "/mnt/production-source"
            failures, _ = phase4.preflight()
            self.assertTrue(any(item["name"] == "unsafe-NAS_SOURCE_DIR" for item in failures))

    def test_preflight_ignores_preserved_scenario_symlinks_but_checks_mount_paths(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            historical_source = (
                Path(env["P4_ROOT"]) / "scenarios" / "old-attempt" / "security"
                / "filesystem" / "source"
            )
            historical_source.mkdir(parents=True)
            (historical_source / "alias.txt").symlink_to(Path(env["NAS_SOURCE_DIR"]))
            failures, _ = phase4.preflight()
            self.assertFalse(any(item["name"] == "unexpected-symlink" for item in failures))

            (Path(env["NAS_SOURCE_DIR"]) / "unsafe-link").symlink_to(Path(env["NAS_SOURCE_DIR"]))
            failures, _ = phase4.preflight()
            self.assertTrue(any(item["name"] == "unexpected-symlink" for item in failures))

    def test_sanitization_removes_private_paths_and_digests(self):
        text = f"{ROOT}/.phase4-synthetic.unit source secret=abc sha256:{'c' * 64}"
        sanitized = phase4.sanitize(text)
        self.assertNotIn(str(ROOT), sanitized)
        self.assertIn("<P4_PATH>", sanitized)
        self.assertIn("secret=<REDACTED>", sanitized)
        self.assertIn("<SHA256>", sanitized)

    def test_fail_and_blocked_prevent_overall_pass(self):
        for status in (phase4.FAIL, phase4.BLOCKED):
            with self.subTest(status=status):
                overall, counts = phase4.overall_status([
                    phase4.result(phase4.PASS, "test", "pass"),
                    phase4.result(status, "test", "mandatory"),
                ])
                self.assertEqual(overall, status)
                self.assertEqual(counts[status], 1)

    def test_concurrent_duplicate_launch_requires_success_and_verified_lock_contention(self):
        contention = ("", "OSError: [Errno 11] Resource temporarily unavailable")
        success = ("updated=1 errors=0", "")
        for codes, outputs in (
            ([0, 2], [success, contention]),
            ([2, 0], [contention, success]),
        ):
            with self.subTest(codes=codes):
                self.assertTrue(phase4.concurrent_launch_is_valid(codes, outputs))

        self.assertFalse(phase4.concurrent_launch_is_valid(
            [0, 2], [success, ("", "exit 2")],
        ))
        self.assertFalse(phase4.concurrent_launch_is_valid(
            [0, 1], [success, contention],
        ))

    def test_pdf_fixtures_encode_image_only_and_encryption_cases(self):
        image_only = phase4.image_only_pdf()
        self.assertIn(b"/Subtype /Image", image_only)
        self.assertIn(b"/Im1 Do", image_only)
        self.assertNotIn(b"F1 12 Tf", image_only)

        encrypted = phase4.encrypted_pdf()
        self.assertIn(b"/Encrypt 6 0 R", encrypted)
        self.assertIn(b"/Filter /Standard", encrypted)
        self.assertIn(b"/O <", encrypted)
        self.assertIn(b"/U <", encrypted)

    def test_machine_and_human_reports_are_written(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            root = phase4.validation_root(env["P4_ROOT"])
            execution, run_directory = phase4.begin_execution(root, "functional", env)
            phase4.complete_execution(root, run_directory, env, execution, "COMPLETED", [
                phase4.result(phase4.PASS, "test", "passing"),
                phase4.result(phase4.SKIP, "test", "skipped"),
            ])
            machine = run_directory / "phase4-validation-results.json"
            human = run_directory / "phase4-sanitized-evidence.md"
            raw = run_directory / "raw"
            self.assertTrue(machine.is_file())
            self.assertTrue(human.is_file())
            self.assertTrue(raw.is_dir())
            report = machine.read_text(encoding="utf-8")
            self.assertIn('"overall_status": "SKIP"', report)
            self.assertIn("P4_PROJECT", human.read_text(encoding="utf-8"))

    def test_scenario_creation_is_fresh_despite_old_nested_fixtures_and_sqlite(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            root = Path(env["P4_ROOT"])
            old_execution = root / "scenarios" / "interrupted-attempt"
            old_scenario = old_execution / "functional" / "lifecycle"
            old_nested = old_scenario / "source" / "nested"
            old_nested.mkdir(parents=True)
            (old_nested / "minutes.md").write_text("preserved old fixture", encoding="utf-8")
            old_state = old_scenario / "state"
            old_state.mkdir()
            old_db = old_state / "index.sqlite3"
            with sqlite3.connect(old_db) as database:
                database.execute("CREATE TABLE preserved (value TEXT)")
                database.execute("INSERT INTO preserved VALUES ('old-state')")

            env["P4_EXECUTION_ROOT"] = str(root / "scenarios" / "fresh-attempt")
            new_root, scenario = phase4.prepare_scenario(env, "functional", "lifecycle")
            new_nested = new_root / "source" / "nested"
            new_nested.mkdir()
            (new_nested / "minutes.md").write_text("fresh fixture", encoding="utf-8")
            self.assertEqual(scenario["NAS_STATE_DIR"], str(new_root / "state"))
            self.assertFalse((new_root / "state" / "index.sqlite3").exists())
            self.assertEqual((old_nested / "minutes.md").read_text(encoding="utf-8"), "preserved old fixture")
            with sqlite3.connect(old_db) as database:
                self.assertEqual(database.execute("SELECT value FROM preserved").fetchone()[0], "old-state")

    def test_two_full_attempts_use_distinct_scenarios_and_preserve_prior_evidence(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            legacy_report = Path(env["P4_ROOT"]) / "evidence" / "phase4-validation-results.json"
            legacy_report.parent.mkdir()
            legacy_report.write_text('{"legacy":"preserve"}', encoding="utf-8")

            first_code, first_calls = self.run_main_with_mocked_categories(
                env, ["phase4_validate.py", "all"],
            )
            latest_path = Path(env["P4_ROOT"]) / "evidence" / "latest-run.json"
            first = json.loads(latest_path.read_text(encoding="utf-8"))
            first_report = Path(env["P4_ROOT"]) / first["run_directory"] / "phase4-validation-results.json"

            second_code, second_calls = self.run_main_with_mocked_categories(
                env, ["phase4_validate.py", "all"],
            )
            second = json.loads(latest_path.read_text(encoding="utf-8"))
            second_report = Path(env["P4_ROOT"]) / second["run_directory"] / "phase4-validation-results.json"

            self.assertEqual(first_code, 0)
            self.assertEqual(second_code, 0)
            self.assertEqual(first_calls, list(phase4.VALIDATION_CATEGORIES))
            self.assertEqual(second_calls, list(phase4.VALIDATION_CATEGORIES))
            self.assertNotEqual(first["execution_id"], second["execution_id"])
            self.assertNotEqual(first["scenario_directory"], second["scenario_directory"])
            self.assertTrue(first_report.is_file())
            self.assertTrue(second_report.is_file())
            self.assertEqual(json.loads(legacy_report.read_text(encoding="utf-8")), {"legacy": "preserve"})

    def test_category_rerun_executes_only_requested_category(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            code, calls = self.run_main_with_mocked_categories(
                env, ["phase4_validate.py", "all", "--rerun", "pdf"],
            )
            self.assertEqual(code, 0)
            self.assertEqual(calls, ["pdf"])

    def test_concurrent_attempt_is_blocked_without_overwriting_current_run(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            root = phase4.validation_root(env["P4_ROOT"])
            lock_fd = phase4.acquire_validation_lock(root / "evidence")
            self.assertIsNotNone(lock_fd)
            try:
                with (
                    patch.object(sys, "argv", ["phase4_validate.py", "all"]),
                    patch.object(phase4, "preflight", return_value=([], env)),
                    patch("builtins.print"),
                ):
                    self.assertEqual(phase4.main(), 2)
            finally:
                phase4.release_validation_lock(lock_fd)
            self.assertFalse((root / "evidence" / "latest-run.json").exists())

    def test_unexpected_category_exception_writes_failure_evidence(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            code, calls = self.run_main_with_mocked_categories(
                env, ["phase4_validate.py", "all"], failing_category="functional",
            )
            latest = json.loads((Path(env["P4_ROOT"]) / "evidence" / "latest-run.json").read_text(encoding="utf-8"))
            run_directory = Path(env["P4_ROOT"]) / latest["run_directory"]
            report = json.loads((run_directory / "phase4-validation-results.json").read_text(encoding="utf-8"))
            self.assertEqual(code, 1)
            self.assertEqual(calls, list(phase4.VALIDATION_CATEGORIES))
            self.assertEqual(latest["overall_status"], "FAIL")
            self.assertTrue(any(item["name"] == "unexpected-exception" for item in report["results"]))
            self.assertTrue((run_directory / "phase4-sanitized-evidence.md").is_file())
            self.assertNotIn(str(ROOT), (run_directory / "phase4-sanitized-evidence.md").read_text(encoding="utf-8"))

    def test_unexpected_identity_exception_is_recorded_as_failed_execution(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            with (
                patch.object(sys, "argv", ["phase4_validate.py", "all"]),
                patch.object(phase4, "preflight", return_value=([], env)),
                patch.object(phase4, "verify_docker_identity", side_effect=RuntimeError("identity failed")),
                patch("builtins.print"),
            ):
                self.assertEqual(phase4.main(), 1)
            latest = json.loads((Path(env["P4_ROOT"]) / "evidence" / "latest-run.json").read_text(encoding="utf-8"))
            report = json.loads(
                (Path(env["P4_ROOT"]) / latest["run_directory"] / "phase4-validation-results.json")
                .read_text(encoding="utf-8")
            )
            self.assertEqual(latest["status"], "FAILED")
            self.assertEqual(latest["overall_status"], "FAIL")
            self.assertIn("unexpected-exception", {item["name"] for item in report["results"]})

    def test_status_rejects_stale_legacy_report_without_current_manifest(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            evidence = Path(env["P4_ROOT"]) / "evidence"
            evidence.mkdir()
            (evidence / "phase4-validation-results.json").write_text(
                '{"overall_status":"PASS","counts":{}}', encoding="utf-8",
            )
            with patch("builtins.print"):
                self.assertEqual(phase4.status_command(None), 2)

    def test_status_recovers_interrupted_attempt_and_preserves_old_evidence(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as temporary:
            env = self.configured_environment(temporary)
            root = phase4.validation_root(env["P4_ROOT"])
            lock_fd = phase4.acquire_validation_lock(root / "evidence")
            execution, _ = phase4.begin_execution(root, "functional", env)
            phase4.release_validation_lock(lock_fd)

            with patch("builtins.print"):
                self.assertEqual(phase4.status_command(None), 2)

            latest = json.loads((root / "evidence" / "latest-run.json").read_text(encoding="utf-8"))
            report_path = root / latest["run_directory"] / "phase4-validation-results.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(execution["execution_id"], latest["execution_id"])
            self.assertEqual(latest["status"], "INTERRUPTED")
            self.assertEqual(latest["overall_status"], "FAIL")
            self.assertEqual(report["execution"]["status"], "INTERRUPTED")
            self.assertIn("interrupted", {item["name"] for item in report["results"]})


if __name__ == "__main__":
    unittest.main()
