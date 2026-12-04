from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import phase_control


def state_for(prerequisite: str = "4") -> dict:
    return {
        "active_phase": prerequisite,
        "lifecycle_status": "COMPLETED",
        "owner_approval": {"phase": prerequisite, "decision": "APPROVED"},
    }


class AuthorizationWorkflowTests(unittest.TestCase):
    def test_remaining_phases_have_prompts_and_release_targets(self) -> None:
        expected = {
            "5": "v0.2.0",
            "6": "v0.3.0",
            "7A": "v1.0.0-rc.1",
            "7B": "v1.0.0",
            "8": "v1.1.0+",
        }
        self.assertEqual(
            {phase: definition["release"] for phase, definition in phase_control.PHASES.items()},
            expected,
        )
        for phase in expected:
            plan = phase_control.authorization_plan(
                state_for(phase_control.PHASES[phase]["prerequisite"]), phase, "rufus"
            )
            self.assertTrue((phase_control.ROOT / plan["prompt"]).is_file())

    def test_authorization_requires_completed_immediate_prerequisite(self) -> None:
        with self.assertRaisesRegex(ValueError, "active prerequisite"):
            phase_control.authorization_plan(state_for("3"), "5", "rufus")
        incomplete = state_for("4")
        incomplete["lifecycle_status"] = "IN_PROGRESS"
        with self.assertRaisesRegex(ValueError, "not COMPLETED"):
            phase_control.authorization_plan(incomplete, "5", "rufus")

    def test_authorization_transitions_only_the_canonical_state_shape(self) -> None:
        data = state_for("4")
        original = copy.deepcopy(data)
        plan = phase_control.authorization_plan(data, "5", "rufus")
        phase_control.apply_authorization(data, plan, "rufus", "2026-12-04T00:00:00Z")
        self.assertEqual(data["active_phase"], "5")
        self.assertEqual(data["application_current_phase"], "5")
        self.assertEqual(data["active_phase_prompt"], "docs/prompts/PHASE_5_PROMPT.md")
        self.assertEqual(data["lifecycle_status"], "IN_PROGRESS")
        self.assertIsNone(data["owner_approval"])
        self.assertEqual(data["phase_authorization"]["decision"], "AUTHORIZED")
        self.assertEqual(data["phase_authorization_history"][0]["release_target"], "v0.2.0")
        self.assertEqual(original["active_phase"], "4")

    def test_readme_closeout_requires_verified_current_phase_record(self) -> None:
        data = state_for("5")
        self.assertFalse(phase_control.readme_closeout_is_verified(data))
        data["readme_closeout"] = {"status": "VERIFIED", "phase": "4"}
        self.assertFalse(phase_control.readme_closeout_is_verified(data))
        data["readme_closeout"]["phase"] = "5"
        self.assertTrue(phase_control.readme_closeout_is_verified(data))


if __name__ == "__main__":
    unittest.main()
