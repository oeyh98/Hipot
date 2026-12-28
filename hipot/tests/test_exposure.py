"""Check aggregate-only exposure evidence and the corrected document fields independently."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from hipot_documents import assess_documents  # noqa: E402


class ExposureTests(ReviewCase):
    section = "documents"

    def setUp(self):
        self.files = samples("exposure")
        self.policy = self.files["document-policy.json"]
        self.data = self.files["document-checks.json"]
        self.row = self.data["results"][0]
        self.scope = self.policy["exposure"]
        self.record = self.row["exposure"]
        self.api = self.record["channels"]["api"]
        self.events = self.record["channels"]["analytics"]
        self.seen = self.row["observed"]
        self.scope["artifact"] = self.record["artifact"] = PRIVATE
        self.scope["id"] = self.record["id"] = 91033781

    def fixed(self):
        self.seen["analytics"] = ["event"]

    def assess(self):
        return assess_documents(self.policy, self.data, None)

    def test_overlapping_counts_and_a_partial_fix(self):
        report, out, ledger = self.review("fix")
        row = report["records"][0]
        self.assertEqual(row["areas"]["affected"], "verified")
        self.assertEqual(row["areas"]["data"], "fix")
        self.assertEqual(row["exposure"]["distinct"], 9)
        self.assertEqual(row["exposure"]["channels"]["api"]["distinct"], 7)
        self.assertIn("전체 경로 중복 제거 9명", out)
        self.assertNotIn("전체 경로 중복 제거 11명", out)
        self.assertIn("API 응답 · 기존 노출 필드 1개 제거 · 필수 필드 유지", out)
        self.assertIn("분석 이벤트 · 기존 노출 필드 1개 잔존", out)
        self.assertIn("원본 집계에서 경로 간 중복을 제거했고", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"] if x["state"] == "open"],
            ["document.field_recheck"],
        )
        self.fixed()
        self.review("verified")

    def test_no_union_inferred_when_a_total_or_period_is_missing(self):
        self.fixed()
        for item, key in (
            (self.record, "distinct"),
            (self.events, "distinct"),
            (self.api, "days"),
            (self.record, "channels"),
            (self.record["channels"], "analytics"),
            (self.api["days"], "2026-11-02"),
        ):
            value = item.pop(key)
            report, out, _ = self.review("missing")
            row = report["records"][0]
            self.assertEqual(row["areas"]["data"], "verified")
            self.assertIsNone(row["exposure"]["distinct"])
            self.assertIn("전체 영향 인원 미확인", out)
            item[key] = value

    def test_missing_history_never_hides_remaining_contact_field(self):
        self.record.pop("channels")
        report, out, _ = self.review("fix")
        self.assertEqual(report["records"][0]["areas"]["affected"], "missing")
        self.assertIn("분석 이벤트 · 기존 노출 필드 1개 잔존", out)

    def test_zero_is_a_submitted_count_including_leap_day(self):
        self.fixed()
        self.scope["channels"]["api"].update(start="2024-02-28", end="2024-03-01")
        self.api.update(days={"2024-02-28": 0, "2024-03-01": 0}, distinct=0)
        self.events.update(days={"2026-11-02": 0, "2026-11-03": 0}, distinct=0)
        self.record["distinct"] = 0
        self.assertIn("2/3일 · 일별 집계 누락", self.review("missing")[1])
        self.api["days"]["2024-02-29"] = 0
        self.assertIn("전체 경로 중복 제거 0명", self.review("verified")[1])

    def test_single_day_and_single_channel_require_exact_count(self):
        self.fixed()
        self.scope["channels"].pop("api")
        self.record["channels"].pop("api")
        self.scope["channels"]["analytics"]["end"] = "2026-11-02"
        self.events["days"].pop("2026-11-03")
        for path, total in product(range(6), repeat=2):
            self.events["distinct"] = path
            self.record["distinct"] = total
            self.assertEqual(self.assess().status, "verified" if path == total == 3 else "conflict")

    def test_counts_are_between_the_maximum_and_sum_at_each_level(self):
        self.fixed()
        for api, events, total in product((3, 4, 8, 10, 11), (2, 3, 4, 5, 6), range(18)):
            self.api["distinct"], self.events["distinct"], self.record["distinct"] = api, events, total
            valid = 4 <= api <= 10 and 3 <= events <= 5 and max(api, events) <= total <= api + events
            row = self.assess().records[0]
            self.assertEqual(row["areas"]["affected"], "verified" if valid else "conflict")
            self.assertEqual(row["exposure"]["distinct"], total if valid else None)

    def test_out_of_scope_days_channels_and_duplicate_receipt(self):
        self.fixed()
        self.api["days"]["2026-10-31"] = self.api["days"].pop("2026-11-02")
        self.assertIn("기간 밖 기록", self.review("conflict")[1])
        self.api["days"]["2026-11-02"] = self.api["days"].pop("2026-10-31")
        self.record["channels"]["screen"] = {}
        self.assertIn("승인 범위 밖", self.review("conflict")[1])
        self.record["channels"].pop("screen")
        self.data["results"].append(dict(self.row, run="other"))
        self.assertIn("재검사 증빙 번호 중복", self.review("conflict")[1])

    def test_missing_identity_or_wrong_incident_does_not_credit_recovery(self):
        self.fixed()
        for key in ("id", "artifact", "build", "receipt"):
            value = self.record.pop(key)
            self.assertEqual(self.assess().status, "missing")
            self.record[key] = value
            if key != "receipt":
                self.record[key] = "wrong" if key == "artifact" else 1
                self.assertEqual(self.assess().status, "conflict")
                self.record[key] = value
        self.record["id"] = 111
        self.seen["analytics"].append("email")
        report, out, _ = self.review("fix")
        self.assertEqual(report["records"][0]["areas"]["affected"], "conflict")
        self.assertIn("미승인 필드", out)
        self.assertNotIn("전체 경로 중복 제거 9명", out)

    def test_a_new_build_and_different_artifact_are_required(self):
        self.fixed()
        for key, value in (("build", 42), ("build", 43), ("artifact", self.policy["artifact"])):
            old = self.scope[key]
            self.record[key] = self.scope[key] = value
            self.assertEqual(self.assess().status, "conflict")
            self.record[key] = self.scope[key] = old

    def test_expanding_permission_does_not_hide_retained_field(self):
        self.policy["allowed"]["analytics"].append("email")
        self.assertIn("기존 노출 필드 1개 잔존", self.review("fix")[1])
        self.fixed()
        self.assertIn("제거·유지 조건과 허용 목록 충돌", self.review("conflict")[1])

    def test_empty_or_unavailable_response_does_not_prove_field_removal(self):
        self.fixed()
        self.seen["api"] = []
        self.assertIn("정상 응답의 필수 필드 미확인", self.review("missing")[1])
        self.seen.pop("api")
        self.review("missing")
        self.seen["api"] = ["amount", "quote_id"]
        for key in ("active", "authorized"):
            for status, expected in (("fail", "restore"), ("skip", "missing")):
                self.row["checks"][key] = status
                row = self.review(expected)[0]["records"][0]
                self.assertEqual(row["areas"]["affected"], "verified")
                self.assertEqual(row["areas"]["data"], "missing")
                self.assertNotIn("제거 · 필수 필드 유지", " ".join(row["exposure"]["notes"]["data"]))
            self.row["checks"][key] = "pass"

    def test_new_field_in_affected_or_other_channel_still_blocks(self):
        self.fixed()
        for key in self.seen:
            self.seen[key].append(PRIVATE)
            self.assertIn("기타 필드", self.review("fix")[1])
            self.seen[key].pop()

    def test_conflicting_aggregates_on_same_artifact_do_not_publish_a_total(self):
        self.fixed()
        other = deepcopy(self.row)
        other["run"] = "other"
        other["exposure"].update(distinct=10, receipt=903)
        self.data["results"].append(other)
        report, out, _ = self.review("conflict")
        row = report["records"][0]
        self.assertEqual(row["conflicts"], {"affected": [2]})
        self.assertIsNone(row["exposure"]["distinct"])
        self.assertNotIn("전체 경로 중복 제거 9명", out)
        other["exposure"]["distinct"] = 9
        self.review("verified")
        other["exposure"]["channels"]["api"]["days"]["2026-11-02"] = 4
        self.review("conflict")
        other["artifact"] = "different"
        self.review("verified")

    def test_disputed_field_check_does_not_discard_consistent_past_counts(self):
        other = deepcopy(self.row)
        other["run"] = "other"
        other["exposure"]["receipt"] = 902
        self.data["results"].append(other)
        self.fixed()
        report, out, ledger = self.review("conflict")
        self.assertEqual(report["records"][0]["conflicts"], {"data": [2]})
        self.assertIn("전체 경로 중복 제거 9명", out)
        self.assertNotIn(
            "document.field_recheck", [item["topic"] for item in ledger["history"]["items"]]
        )

    def test_optional_scope_requires_approval_and_the_matched_row(self):
        self.fixed()
        scope = self.policy.pop("exposure")
        self.review("missing")
        other = deepcopy(self.row)
        other.update(run="other", artifact="unrelated")
        self.row.pop("exposure")
        self.data["results"].append(other)
        self.assertNotIn("exposure", self.review("verified")[0]["records"][0])
        self.policy["exposure"] = scope
        self.review("missing")
        self.files.pop("document-policy.json")
        self.review("missing")

    def test_project_exposes_separate_statuses_only_in_area_five(self):
        self.files = {**samples("project"), **self.files}
        report, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(areas["05"]["status"], "fix")
        self.assertEqual([task["status"] for task in areas["05"]["tasks"]], ["fix", "verified"])
        self.assertEqual(report["records"][0]["areas"]["authentication"], "verified")
        self.files.pop("document-checks.json")
        self.assertIsNone(self.review("missing")[0]["evidence"])

    def test_dates_unknown_fields_and_ambiguous_counts_are_rejected(self):
        scope = self.scope["channels"]["api"]
        for source, key, value in (
            (self.policy, "exposure", None),
            (self.row, "exposure", []),
            (self.record, "subjects", [PRIVATE]),
            (self.record, "receipt", True),
            (self.record, "distinct", 1.0),
            (self.api, "distinct", -1),
            (self.api["days"], "2026-11-01", False),
            (self.api["days"], "2026-11-02", 1000000000),
            (self.api["days"], "2026-02-29", 3),
            (self.api["days"], PRIVATE, 3),
            (self.api, "days", []),
            (self.api, "people", [PRIVATE]),
            (scope, "start", "2026-11-04"),
            (scope, "start", "20261101"),
            (scope, "end", "2026-11-31"),
            (scope, "fields", ["phone", "phone"]),
            (scope, "required", []),
            (scope, "required", ["phone"]),
            (self.scope, "channels", {}),
            (self.scope["channels"], PRIVATE, {}),
        ):
            old = source.copy()
            source[key] = value
            self.review("invalid")
            source.clear()
            source.update(old)
