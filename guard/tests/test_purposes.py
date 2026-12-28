"""Exercise redacted field-level necessity decisions through the packaged review CLI."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_documents import assess_documents  # noqa: E402
from guard_purposes import DECISIONS, NEEDS, USES  # noqa: E402


class PurposesTests(ReviewCase):
    section = "documents"

    def setUp(self):
        self.files = samples("purposes")
        self.policy = self.files["document-policy.json"]
        self.data = self.files["document-checks.json"]
        self.row = self.data["results"][0]
        self.approved = self.policy["purposes"]
        self.proof = self.row["purposes"]
        self.proof["receipt"] = 91033781
        self.entries = self.proof["channels"]
        self.email = self.entries["analytics"]["email"]
        self.phone = self.entries["analytics"]["phone"]
        self.allowed = self.policy["allowed"]
        self.observed = self.row["observed"]

    def fixed(self):
        self.entries["api"]["email"]["approval"] = self.approved["api"]["email"]["approval"]
        self.email["purpose"] = "contact"
        self.allowed["analytics"].remove("phone")

    def assess(self):
        return assess_documents(self.policy, self.data, None).records[0]

    def test_demo_distinguishes_in_scope_delivery_unknown_authority_and_excess_permission(self):
        section, out, ledger = self.review("fix")
        row = section["records"][0]
        self.assertEqual(
            row["areas"],
            dict(
                authentication="verified",
                isolation="verified",
                data="verified",
                purpose_screen="verified",
                purpose_api="missing",
                purpose_analytics="fix",
            ),
        )
        self.assertIn("이메일 · 승인 번호 미확인 · 전달 확인", out)
        self.assertIn("승인 목적 연락 · 검토 목적 이용 분석 · 전달 확인", out)
        self.assertIn("전화번호 · 불필요한 필드 허용 · 이번 응답 미포함", out)
        self.assertNotIn("노출 후 복구", out)
        items = row["purposes"]["purpose_analytics"]["items"]
        self.assertEqual(
            [(i["number"], i["delivered"]) for i in items], [(1, True), (2, True), (3, False)]
        )
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"] if x["state"] == "open"],
            ["document.purpose_analytics"],
        )

    def test_matching_review_and_removed_unused_field(self):
        self.fixed()
        section, out, _ = self.review("verified")
        self.assertIn("불필요한 허용 항목 삭제·미전달 확인", out)
        item = section["records"][0]["purposes"]["purpose_analytics"]["items"][-1]
        self.assertFalse(item["allowed"])
        self.assertFalse(item["delivered"])

    def test_unused_is_not_inferred_from_a_single_response(self):
        self.fixed()
        self.allowed["analytics"].append("phone")
        self.phone["necessity"] = "required"
        self.review("verified")
        self.phone["necessity"] = "unknown"
        self.review("missing")
        self.phone["necessity"] = "unneeded"
        self.observed.pop("analytics")
        self.assertIn("불필요한 필드 허용 · 전달 미확인", self.review("fix")[1])

    def test_retirement_requires_normal_read_and_complete_evidence(self):
        self.fixed()
        for key in ("active", "authorized"):
            self.row["checks"][key] = "fail"
            self.assertEqual(
                self.review("restore")[0]["records"][0]["areas"]["purpose_analytics"], "missing"
            )
            self.row["checks"][key] = "pass"
        observed = self.observed.pop("analytics")
        self.review("missing")
        self.observed["analytics"] = observed
        for key in ("purpose", "approval", "necessity"):
            old = self.phone.pop(key)
            self.assertEqual(self.assess()["areas"]["purpose_analytics"], "missing")
            self.phone[key] = old
        self.phone["purpose"] = "support"
        self.review("conflict")
        self.phone["purpose"] = "contact"
        self.observed["analytics"].append("phone")
        self.assertIn("허용 목록에서 빠졌지만 계속 전달", self.review("fix")[1])

    def test_approved_purpose_and_every_review_state(self):
        self.fixed()
        for purpose, decision, need in product(USES, DECISIONS, NEEDS):
            self.email.update(purpose=purpose, decision=decision, necessity=need)
            if (
                purpose != "contact"
                or decision in ("denied", "expired", "revoked")
                or need == "unneeded"
            ):
                expected = "fix"
            elif decision == "pending" or need == "unknown":
                expected = "missing"
            else:
                expected = "verified"
            self.assertEqual(
                self.assess()["areas"]["purpose_analytics"], expected, (purpose, decision, need)
            )

    def test_authorship_and_purpose_require_exact_same_channel_and_approval(self):
        self.fixed()
        self.email["approval"] = self.approved["api"]["email"]["approval"]
        self.assertIn("승인 번호 불일치", self.review("conflict")[1])
        self.email["approval"] = self.approved["analytics"]["email"]["approval"]
        for source in (self.approved["analytics"]["email"], self.email):
            for key in list(source):
                saved = source.pop(key)
                self.assertEqual(self.assess()["areas"]["purpose_analytics"], "missing", key)
                source[key] = saved
        self.approved["analytics"].pop("email")
        self.assertIn("목적 승인 기준 미제출", self.review("missing")[1])

    def test_approval_gap_does_not_hide_other_violations(self):
        self.fixed()
        self.entries["analytics"].pop("event")
        self.email["decision"] = "revoked"
        section, out, _ = self.review("fix")
        self.assertTrue(section["records"][0]["purposes"]["purpose_analytics"]["incomplete"])
        self.assertIn("승인 철회", out)
        self.assertIn("필요성 검토 기록 미제출", out)

    def test_extra_unbound_evidence_or_empty_lists(self):
        self.fixed()
        self.entries["screen"][PRIVATE] = dict(self.email)
        self.review("conflict")
        for mapping, value in (
            (self.entries, {}),
            (self.approved, {}),
            (self.observed, []),
            (self.allowed, []),
        ):
            mapping["screen"] = value
        self.assertIn("허용 필드 없음", self.review("verified")[1])
        self.entries.pop("screen")
        self.review("missing")

    def test_missing_files_or_one_sided_submission_is_not_a_pass(self):
        self.fixed()
        for target, key in (
            (self.row, "purposes"),
            (self.policy, "purposes"),
            (self.proof, "receipt"),
            (self.allowed, "api"),
            (self.approved, "api"),
            (self.proof, "channels"),
            (self.entries, "api"),
            (self.files, "document-policy.json"),
            (self.files, "document-checks.json"),
        ):
            value = target.pop(key)
            self.review("missing")
            target[key] = value

    def test_foreign_run_cannot_opt_in_a_legacy_review(self):
        other = deepcopy(self.row)
        other.update(run="other")
        self.policy.pop("purposes")
        self.row.pop("purposes")
        self.data["results"].append(other)
        self.assertNotIn("purposes", self.review("verified")[0]["records"][0])

    def test_same_artifact_counterevidence_affects_only_disputed_path(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(run="other")
        other["purposes"]["channels"]["screen"]["company"]["decision"] = "expired"
        self.data["results"].append(other)
        self.assertIn("검토 증빙 번호 중복", self.review("conflict")[1])
        other["purposes"]["receipt"] = 200
        section, _, ledger = self.review("conflict")
        self.assertEqual(section["records"][0]["conflicts"], {"purpose_screen": [2]})
        self.assertTrue(section["records"][0]["purposes"]["purpose_screen"]["incomplete"])
        self.assertNotIn("document.purpose_screen", [x["topic"] for x in ledger["history"]["items"]])
        other["artifact"] = "different"
        self.review("verified")

    def test_recovery_and_prevention_remain_independent_in_project(self):
        exposure = samples("exposure")
        self.policy["exposure"] = exposure["document-policy.json"]["exposure"]
        self.row["exposure"] = exposure["document-checks.json"]["results"][0]["exposure"]
        self.files = {**samples("project"), **self.files}
        section, out, ledger = self.review("fix")
        row = section["records"][0]
        self.assertEqual(row["areas"]["affected"], "verified")
        self.assertEqual(row["areas"]["data"], "fix")
        self.assertIn("전체 경로 중복 제거 9명", out)
        self.assertIn("기능 담당자가 경로별 사용 목적", out)
        self.assertIn("원본 집계에서 경로 간 중복", out)
        self.assertIn("불필요한 필드 허용", out)
        areas = ledger["project"]["areas"]
        self.assertEqual(
            [t["status"] for t in areas["05"]["tasks"]],
            ["fix", "verified", "missing", "fix", "verified"],
        )
        self.assertEqual(areas["05"]["status"], "fix")

    def test_unknown_field_identifiers_and_approval_numbers_are_not_printed(self):
        self.fixed()
        self.allowed["api"].append(PRIVATE)
        self.observed["api"].append(PRIVATE)
        self.approved["api"][PRIVATE] = dict(purpose="display", approval=91033781)
        self.entries["api"][PRIVATE] = dict(
            self.approved["api"][PRIVATE], decision="expired", necessity="required"
        )
        self.assertIn("기타 필드 · 승인 만료", self.review("fix")[1])

    def test_failing_fields_are_shown_before_passes_without_dropping_ledger_rows(self):
        self.fixed()
        for index in range(9):
            field = f"alias-{index}"
            self.allowed["screen"].append(field)
            self.approved["screen"][field] = dict(purpose="display", approval=510 + index)
            self.entries["screen"][field] = dict(
                self.approved["screen"][field], decision="approved", necessity="required"
            )
        self.entries["screen"]["alias-8"]["decision"] = "denied"
        section, out, _ = self.review("fix")
        self.assertIn("12번 기타 필드 · 승인 거절", out)
        self.assertEqual(len(section["records"][0]["purposes"]["purpose_screen"]["items"]), 12)

    def test_malformed_and_free_text_inputs_are_rejected(self):
        for entry, key, value in (
            (self.policy, "purposes", None),
            (self.approved, PRIVATE, {}),
            (self.approved["api"]["email"], "purpose", PRIVATE),
            (self.approved["api"]["email"], "necessity", "required"),
            (self.email, "approval", True),
            (self.phone, "approval", 0),
            (self.email, "reason", PRIVATE),
            (self.email, "necessity", PRIVATE),
            (self.email, "decision", []),
            (self.proof, "receipt", -1),
            (self.proof, "channels", []),
            (self.proof, "extra", PRIVATE),
            (self.entries, "screen", []),
        ):
            original = entry.copy()
            entry[key] = value
            self.review("invalid")
            entry.clear()
            entry.update(original)
