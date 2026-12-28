"""Verify raw observations separately from the approved policy comparison."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from hipot_access import observe_change, observe_read  # noqa: E402
from hipot_accounts import compare_access, expected_access  # noqa: E402


class ObservationTests(unittest.TestCase):
    def test_explicit_denial_needs_an_unchanged_store(self):
        def change(created, matched):
            return observe_change(accepted=False, rejected=True, created=created, matched=matched)

        self.assertEqual(change(0, 0), "denied")
        self.assertEqual(change(1, 1), "unexpected")
        self.assertEqual(change(1, 0), "unexpected")

    def test_success_needs_exactly_one_matching_new_row(self):
        def change(created, matched):
            return observe_change(accepted=True, rejected=False, created=created, matched=matched)

        self.assertEqual(change(1, 1), "allowed")
        self.assertEqual(change(0, 0), "error")
        self.assertEqual(change(2, 1), "unexpected")
        self.assertEqual(change(1, 0), "unexpected")
        for created, matched in ((0, 1), (0, -1), (True, 1), (1, None)):
            self.assertEqual(change(created, matched), "error")

    def test_ambiguous_outcomes_never_prove_denial(self):
        for flags in ((False, False), (True, True), (None, True), (False, 1)):
            self.assertEqual(
                observe_change(accepted=flags[0], rejected=flags[1], created=0, matched=0), "error"
            )
        self.assertEqual(observe_read(visible=False, rejected=False), "error")
        self.assertEqual(observe_read(visible=None, rejected=True), "error")

    def test_content_in_denial_remains_visible(self):
        self.assertEqual(observe_read(visible=True, rejected=True), "allowed")
        self.assertEqual(observe_read(visible=False, rejected=True), "denied")

    def test_write_only_profile_checks_both_directions_and_sessions(self):
        policy = {"write": ["admin"]}
        for tenant in ("A", "B"):
            expected = expected_access(policy, tenant, "admin")
            self.assertEqual(len(expected), 4)
            self.assertEqual(expected["write_" + tenant], "allowed")
            self.assertEqual(list(expected.values()).count("allowed"), 1)
            self.assertNotIn("allowed", expected_access(policy, tenant, "member").values())

    def test_mixed_exposure_and_missing_controls(self):
        rules = expected_access({"invite": ["admin"]}, "A", "member")
        tests = compare_access(rules, dict(after_logout="denied", after_revoke="allowed"), "skip")
        self.assertEqual(tests["after_logout"]["status"], "missing")
        self.assertEqual(tests["after_revoke"]["status"], "fix")
        self.assertEqual(tests["invite"]["status"], "missing")
