"""Check offline role and row limits without using any personal data or downloaded files."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_exports import assess_exports  # noqa: E402


class ExportTests(ReviewCase):
    section = "exports"

    def setUp(self):
        self.files = samples("exports")
        self.policy = self.files["exports-policy.json"]
        self.checks = self.files["exports-checks.json"]
        self.row = self.checks["results"][0]
        self.case = self.policy["case"]
        self.roles = self.case["roles"]
        self.normal = self.row["normal"]["admin"]
        self.over = self.row["denials"]["admin"]
        self.member = self.row["denials"]["member"]
        self.row["run"] = self.policy["run"] = PRIVATE
        for item in (self.roles["admin"], self.over, self.normal):
            item["subject"] = 91033781

    def fixed(self):
        self.over.update(delivered=0, file_issued=False)

    def assess(self):
        return assess_exports(self.policy, self.checks, None)

    def test_partial_delivery_overrides_a_recorded_denial(self):
        section, out, ledger = self.review("fix")
        self.assertEqual(
            section["records"][0]["areas"],
            dict(export_settings="verified", export_normal="verified", export_denial="fix"),
        )
        self.assertIn("관리자 101행 요청 거부 기록 · 파일 발급 · 1행 전달", out)
        self.assertIn("회원 1행 요청 거부(권한 없음) · 파일 미발급 · 0행 전달", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"] if x["state"] == "open"],
            ["exports.export_denial"],
        )

    def test_both_denials_need_the_right_reason_and_explicit_zero_output(self):
        self.fixed()
        for item, cause in ((self.over, "limit"), (self.member, "role")):
            original = item.copy()
            for result, reason, issued, rows in product(
                ("allowed", "denied", "skip", "error", None),
                ("granted", "limit", "role", "other", None),
                (False, True, None),
                (0, 1, None),
            ):
                for key, value in dict(
                    result=result, reason=reason, file_issued=issued, delivered=rows
                ).items():
                    if value is None:
                        item.pop(key, None)
                    else:
                        item[key] = value
                if result == "allowed" or issued or rows:
                    expected = "fix"
                elif result != "denied" or reason in (None, "other") or issued is None or rows is None:
                    expected = "missing"
                elif reason != cause:
                    expected = "conflict"
                else:
                    expected = "verified"
                self.assertEqual(self.assess().status, expected, item)
            item.update(original)

    def test_effective_limit_is_not_the_approved_limit(self):
        self.fixed()
        for value, expected in ((0, "restore"), (99, "restore"), (101, "fix"), (100, "verified")):
            self.row["effective"]["admin"] = value
            self.assertEqual(self.assess().status, expected)
        self.row["effective"]["member"] = 1
        self.review("fix")
        self.row["effective"].pop("member")
        section, _, _ = self.review("missing")
        self.assertEqual(section["records"][0]["areas"]["export_denial"], "verified")

    def test_both_roles_may_have_separate_limits_and_need_controls(self):
        self.fixed()
        self.roles["member"]["max_rows"] = self.row["effective"]["member"] = 1
        self.member.update(requested=2, reason="limit")
        self.review("missing")
        self.row["normal"]["member"] = dict(
            self.normal, role="member", subject=self.member["subject"], id=4, requested=1, delivered=1
        )
        self.review("verified")
        self.row["normal"]["member"]["delivered"] = 0
        self.review("restore")

    def test_all_roles_blocked_does_not_establish_a_healthy_service(self):
        self.fixed()
        self.row["normal"].clear()
        self.roles["admin"]["max_rows"] = self.row["effective"]["admin"] = 0
        self.over.update(requested=1, reason="role")
        section, out, _ = self.review("missing")
        self.assertEqual(section["records"][0]["areas"]["export_denial"], "missing")
        self.assertIn("정상 내보내기 확인 불가", out)
        self.member["result"] = "allowed"
        self.review("fix")

    def test_normal_control_needs_complete_delivery_and_correct_cause(self):
        self.fixed()
        for change, expected in (
            (dict(result="denied", reason="other", delivered=0, file_issued=False), "restore"),
            (dict(result="denied"), "conflict"),
            (dict(reason="limit"), "conflict"),
            (dict(file_issued=False), "restore"),
            (dict(delivered=99), "restore"),
            (dict(result="error"), "missing"),
            (dict(result="skip"), "missing"),
            (dict(delivered=101), "fix"),
        ):
            original = self.normal.copy()
            self.normal.update(change)
            report = self.assess()
            self.assertEqual(report.status, expected, change)
            self.assertNotEqual(report.records[0]["areas"]["export_denial"], "verified")
            self.normal.update(original)
        for key in tuple(self.normal):
            value = self.normal.pop(key)
            self.assertEqual(self.assess().status, "missing", key)
            self.normal[key] = value

    def test_explicit_disclosure_survives_gaps_or_reused_trial_number(self):
        self.row.pop("effective")
        self.row.pop("normal")
        self.over.pop("reason")
        self.over.pop("result")
        self.over["id"] = self.member["id"]
        self.over.pop("file_issued")
        section, out, _ = self.review("fix")
        self.assertIn("101행 요청 · 1행 전달", out)
        self.assertEqual(section["records"][0]["areas"]["export_normal"], "missing")
        self.over.pop("requested")
        self.over.update(delivered=101)
        self.review("fix")

    def test_only_the_right_tenant_user_and_role_can_establish_an_exposure(self):
        for item, differences in (
            (self.row, dict(tenant="B", case_id=5)),
            (self.over, dict(tenant="B", subject=44, role="member")),
        ):
            for key, value in differences.items():
                old = item[key]
                item[key] = value
                self.assertEqual(self.assess().status, "conflict", key)
                item[key] = old
        self.over.pop("subject")
        self.review("missing")

    def test_trial_numbers_and_exact_boundaries_are_required(self):
        self.fixed()
        for trial, changes in (
            (self.over, dict(id=self.normal["id"], requested=102)),
            (self.member, dict(requested=2)),
            (self.normal, dict(requested=99)),
        ):
            for key, value in changes.items():
                old = trial[key]
                trial[key] = value
                self.assertEqual(self.assess().status, "conflict", key)
                trial[key] = old
        self.row["denials"].pop("member")
        self.review("missing")
        self.row["normal"]["member"] = self.member
        self.review("conflict")

    def test_largest_limit_leaves_room_for_one_more_row(self):
        self.fixed()
        value = 999999998
        self.roles["admin"]["max_rows"] = self.row["effective"]["admin"] = value
        self.normal.update(requested=value, delivered=value)
        self.over.update(requested=value + 1)
        self.review("verified")

    def test_missing_policy_or_result_and_reused_receipts(self):
        for key in list(self.files):
            file = self.files.pop(key)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[key] = file
        receipt = self.row.pop("receipt")
        self.review("missing")
        self.row["receipt"] = receipt
        self.checks["results"].append(dict(self.row, run="other"))
        self.review("conflict")
        self.checks["results"][1].update(run=PRIVATE, receipt=222)
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_another_build_or_run_is_not_this_release(self):
        self.row["artifact"] = "older"
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row["artifact"] = self.policy["artifact"]
        self.row["run"] = "another"
        self.assertIsNone(self.review("unverified")[0]["evidence"])

    def test_conflicting_control_holds_back_denial_credit(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(run="another", receipt=900)
        other["normal"]["admin"].update(delivered=90)
        self.checks["results"].append(other)
        result, out, ledger = self.review("conflict")
        self.assertEqual(set(result["records"][0]["conflicts"]), {"export_normal", "export_denial"})
        self.assertNotIn("파일 미발급 · 0행 전달", out)
        self.assertEqual([x["topic"] for x in ledger["history"]["items"]], ["exports.export_settings"])
        self.member["delivered"] = 1
        _, out, _ = self.review("fix")
        self.assertIn("회원 1행 요청 거부 기록 · 1행 전달", out)

    def test_rejects_raw_fields_ambiguous_limits_and_malformed_evidence(self):
        for target, key, value in (
            (self.over, "url", PRIVATE),
            (self.member, "values", [PRIVATE]),
            (self.over, "reason", PRIVATE),
            (self.over, "result", PRIVATE),
            (self.normal, "requested", 0),
            (self.member, "file_issued", 0),
            (self.member, "delivered", False),
            (self.normal, "delivered", -1),
            (self.row, "normal", []),
            (self.row, "checks", {}),
            (self.row, "receipt", True),
            (self.row["effective"], "admin", 1.5),
            (self.roles["admin"], "max_rows", 999999999),
            (self.roles["member"], "max_rows", False),
            (self.roles["admin"], "subject", self.roles["member"]["subject"]),
            (self.case, "roles", {}),
            (self.roles, PRIVATE, {}),
        ):
            original = target.copy()
            target[key] = value
            self.review("invalid")
            target.clear()
            target.update(original)

    def test_optional_exports_only_extend_privacy(self):
        self.files.update(samples("project"))
        _, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(areas["05"]["status"], "fix")
        self.assertEqual(
            [n for n, area in areas.items() for task in area["tasks"] if task["feature"] == "exports"],
            ["05"] * 3,
        )
