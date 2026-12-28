"""Offline multi-device recovery checks, from input validation through report output."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from hipot_sessions import assess_sessions  # noqa: E402


class SessionsTests(ReviewCase):
    section = "sessions"

    def setUp(self):
        self.files = samples("sessions")
        self.policy = self.files["sessions-policy.json"]
        self.target = self.policy["case"]
        self.checks = self.files["sessions-checks.json"]
        self.row = self.checks["results"][0]
        self.items = self.row["sessions"]
        self.control = self.row["control"]
        self.login = self.row["login"]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.target["subject"] = self.login["subject"] = self.row["subject"] = 91033781

    def fixed(self):
        self.items[1]["recheck"] = "denied"

    def check(self, status, **expected):
        result, out, ledger = self.review(status)
        record = result["records"][0]
        for key, value in expected.items():
            self.assertEqual(record["areas"][key], value, out)
        return record["session_counts"], out, ledger

    def test_old_access_returns_only_after_relogin(self):
        self.items[1], self.items[2] = self.items[2], self.items[1]
        counts, out, ledger = self.check(
            "fix", cutoff="verified", login="verified", unaffected="verified", recheck="fix"
        )
        self.assertEqual(
            counts["cutoff"],
            dict(
                required=3,
                blocked=3,
                remaining=0,
                unknown=0,
                devices=dict(required=2, blocked=2, remaining=0, unknown=0),
            ),
        )
        self.assertEqual(
            counts["recheck"],
            dict(
                required=3,
                blocked=2,
                remaining=1,
                unknown=0,
                devices=dict(required=2, blocked=1, remaining=1, unknown=0),
            ),
        )
        self.assertIn("기기 2번 · 세션 2번 접근 허용", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"] if x["state"] == "open"],
            ["sessions.recheck"],
        )

    def test_two_accessible_sessions_on_one_device_are_counted_once(self):
        self.items[2]["recheck"] = "allowed"
        self.items[0]["recheck"] = "skip"
        counts, out, _ = self.check("fix")
        self.assertEqual(counts["recheck"]["remaining"], 2)
        self.assertEqual(
            counts["recheck"]["devices"], dict(required=2, blocked=0, remaining=1, unknown=1)
        )
        self.assertIn("전체 차단 0대 · 접근 허용 1대 · 미확인 1대", out)

    def test_cutoff_failure_survives_recovery(self):
        self.fixed()
        self.items[2]["after"] = "allowed"
        counts, out, _ = self.check("fix", cutoff="fix", recheck="verified")
        self.assertIn("기기 2번 · 세션 3번 접근 허용", out)
        self.assertEqual(counts["recheck"]["blocked"], 3)

    def test_control_and_target_are_independent(self):
        self.control["after"] = "denied"
        _, out, _ = self.check("fix", unaffected="restore", recheck="fix")
        self.assertIn("다른 사용자의 정상 접근을 복구", out)
        self.fixed()
        self.check("restore", unaffected="restore", cutoff="verified")
        self.control["before"] = "skip"
        self.check("missing", unaffected="missing")
        self.control.update(subject=self.row["subject"], before="allowed", after="allowed")
        self.check("conflict", unaffected="conflict")

    def test_approval_must_precede_a_fresh_login(self):
        self.fixed()
        self.login["at"] = self.row["approval"]["at"]
        self.check("conflict", login="conflict", recheck="missing", cutoff="verified")
        self.login["at"] = 40
        self.row["approval"]["at"] = 19
        self.check("conflict", login="conflict", cutoff="verified")
        del self.row["approval"]
        counts, _, _ = self.check("missing", login="missing", recheck="missing")
        self.assertIsNone(counts["recheck"])

    def test_approval_user_and_new_session_binding(self):
        self.fixed()
        for item, key, value in [
            (self.row["approval"], "id", 97),
            (self.login, "subject", 42),
            (self.login, "id", 63),
            (self.login, "id", 64),
        ]:
            old = item[key]
            item[key] = value
            self.check("conflict", login="conflict", recheck="missing")
            item[key] = old

    def test_cannot_verify_old_denials_by_blocking_everyone(self):
        self.login["access"] = "denied"
        counts, _, _ = self.check("fix", login="restore", recheck="fix")
        self.assertEqual(
            counts["recheck"],
            dict(
                required=3,
                blocked=0,
                remaining=1,
                unknown=2,
                devices=dict(required=2, blocked=0, remaining=1, unknown=1),
            ),
        )
        self.fixed()
        self.check("restore", login="restore", recheck="missing")
        self.login.update(result="denied")
        self.assertIsNone(self.check("restore", login="restore")[0]["recheck"])
        self.login.update(access="allowed")
        self.check("conflict", login="conflict")

    def test_stages_are_time_bound_and_no_recheck_is_not_clear(self):
        self.fixed()
        self.row["after_at"] = 38
        self.check("conflict", cutoff="conflict", recheck="verified")
        self.row["after_at"] = 25
        self.row["recheck_at"] = self.login["at"]
        self.check("conflict", recheck="conflict")
        del self.row["recheck_at"]
        self.check("missing", recheck="missing", cutoff="verified")
        del self.row["before_at"]
        self.check("missing", cutoff="missing")

    def test_partial_inventory_retains_positive_access(self):
        self.row["status"] = "partial"
        self.items.pop()
        counts, _, _ = self.check("fix", cutoff="missing", recheck="fix")
        self.assertEqual(
            counts["recheck"],
            dict(
                required=3,
                blocked=1,
                remaining=1,
                unknown=1,
                devices=dict(required=2, blocked=1, remaining=1, unknown=0),
            ),
        )
        self.assertEqual(counts["cutoff"]["devices"]["unknown"], 1)
        self.fixed()
        self.row["status"] = "complete"
        self.check("missing", recheck="missing")

    def test_equal_count_does_not_cover_duplicate_foreign_or_swapped_sessions(self):
        self.fixed()
        for change in ({"id": 62}, {"id": 77}, {"device": 1}):
            self.items[2] = dict(id=63, device=2, before="allowed", after="denied", recheck="denied")
            self.items[2].update(change)
            counts, _, _ = self.check("conflict", cutoff="conflict", recheck="conflict")
            self.assertLess(counts["cutoff"]["blocked"], 3)

    def test_empty_skipped_or_absent_inventory_does_not_pass(self):
        for status in ("skip", "error"):
            self.row["status"] = status
            self.assertIsNone(self.check("missing", cutoff="missing")[0]["cutoff"])
        self.row.update(status="complete", sessions=[])
        self.assertEqual(self.check("missing")[0]["recheck"]["unknown"], 3)
        self.row.pop("sessions")
        self.check("missing", cutoff="missing", recheck="missing")

    def test_wrong_case_tenant_user_or_duplicate_receipt_excluded(self):
        for key, value in (("case_id", 99), ("tenant", "B"), ("subject", 48)):
            original = self.row[key]
            self.row[key] = value
            self.check("conflict", cutoff="conflict", recheck="conflict")
            self.row[key] = original
        self.checks["results"].append(dict(self.row, run="other"))
        self.check("conflict", login="conflict", cutoff="conflict")

    def test_mismatched_build_or_unconfirmed_source_cannot_satisfy_policy(self):
        self.row["build"] = 40
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row.update(build=42, source="other")
        self.assertIsNone(self.review("unverified")[0]["evidence"])

    def test_contradictory_login_suspends_dependent_credit(self):
        other = deepcopy(self.row)
        other.update(run="other", receipt=402)
        other["login"].update(result="denied", access="denied")
        self.checks["results"].append(other)
        counts, _, _ = self.check("fix")
        self.assertEqual(counts["recheck"]["remaining"], 1)
        self.assertEqual(counts["recheck"]["blocked"], 0)
        self.fixed()
        counts, _, ledger = self.check("conflict")
        self.assertIsNone(counts["recheck"])
        self.assertEqual(
            {x["topic"] for x in ledger["history"]["items"]}, {"sessions.cutoff", "sessions.unaffected"}
        )

    def test_unknown_fields_and_invalid_scopes_are_rejected(self):
        self.login["cookie"] = PRIVATE
        self.review("invalid")
        del self.login["cookie"]
        self.row["receipt"] = True
        self.review("invalid")
        self.row["receipt"] = 405
        for key, value in (("control_session", 61), ("control_subject", 91033781)):
            old = self.target[key]
            self.target[key] = value
            self.review("invalid")
            self.target[key] = old
        self.target["sessions"][1]["id"] = 61
        self.review("invalid")
        self.target["sessions"] = [{"device": 1, "id": 61}, {"device": 1, "id": 62}]
        self.review("invalid")

    def test_one_file_alone_cannot_prove_recovery(self):
        for name in list(self.files):
            part = self.files.pop(name)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[name] = part

    def test_project_adds_only_four_optional_checks_in_authentication(self):
        self.files.update(samples("project"))
        _, _, ledger = self.check("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(areas["02"]["status"], "fix")
        self.assertEqual(
            [n for n, area in areas.items() for task in area["tasks"] if task["feature"] == "sessions"],
            ["02"] * 4,
        )
        self.fixed()
        _, _, ledger = self.check("verified")
        self.assertEqual(ledger["project"]["areas"]["02"]["status"], "fix")

    def test_session_access_cross_product(self):
        for before, after, recheck in product(("allowed", "denied", "error", "skip"), repeat=3):
            self.items[1].update(before=before, after=after, recheck=recheck)
            record = assess_sessions(self.policy, self.checks, None).records[0]
            for stage, access in (("cutoff", after), ("recheck", recheck)):
                expected = (
                    "fix"
                    if access == "allowed"
                    else "verified"
                    if before == "allowed" and access == "denied"
                    else "missing"
                )
                self.assertEqual(record["areas"][stage], expected)
                counts = record["session_counts"][stage]
                self.assertEqual(sum(counts[k] for k in ("blocked", "remaining", "unknown")), 3)
