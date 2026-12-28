"""Synthetic incident drill receipts, using the CLI and both saved formats."""

from copy import deepcopy

from test_features import PRIVATE, ReviewCase, samples


class AlertTests(ReviewCase):
    section = "alerts"

    def setUp(self):
        self.files = samples("alerts")
        self.policy = self.files["alerts-policy.json"]
        self.rows = self.files["alerts-checks.json"]["results"]
        self.row = self.rows[0]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.drills = self.row["drills"]
        self.login = self.drills["unusual_login"]
        self.role = self.drills["role_change"]
        self.gap = self.drills["audit_gap"]
        self.login["delivery"]["receipt"] = 91033781

    def complete(self):
        self.role["delivery"]["seconds"] = 60
        self.gap["delivery"].update(status="received", seconds=180, receipt=503)

    def test_demo_reports_pass_late_and_inconclusive_independently(self):
        report, out, ledger = self.review("fix")
        self.assertEqual(report["evidence"], 1)
        record = report["records"][0]
        self.assertEqual(
            record["areas"], {"unusual_login": "verified", "role_change": "fix", "audit_gap": "missing"}
        )
        self.assertEqual(
            record["drills"]["role_change"]["delivery"], {"status": "received", "seconds": 94}
        )
        self.assertIn("기한 전 종료", out)
        self.assertNotIn("기한 내 미수신", out)
        self.assertIsNone(ledger["operations"])
        self.assertEqual(
            {item["topic"] for item in ledger["history"]["items"]},
            {"alerts.unusual_login", "alerts.role_change"},
        )

    def test_deadline_is_inclusive_and_zero_seconds_allowed(self):
        self.complete()
        self.login["alarm"]["seconds"] = self.login["delivery"]["seconds"] = 0
        self.gap["alarm"]["seconds"] = 120
        self.gap["event"]["gap_seconds"] = 120
        report, _, _ = self.review("verified")
        self.assertEqual(set(report["records"][0]["areas"].values()), {"verified"})

    def test_closed_negative_observation_is_not_a_missing_record(self):
        self.role["delivery"]["seconds"] = 50
        self.gap["delivery"]["seconds"] = 180
        self.login["alarm"].update(status="absent", seconds=65)
        del self.login["delivery"]
        report, out, _ = self.review("fix")
        self.assertIn("담당자 기한 내 미수신", out)
        self.assertIn("기한 내 경보 미발생", out)
        self.assertEqual(report["records"][0]["areas"]["unusual_login"], "fix")

    def test_late_alarm_alone_is_a_failure_even_if_delivery_is_missing(self):
        self.complete()
        self.login["alarm"]["seconds"] = 61
        del self.login["delivery"]
        report, out, _ = self.review("fix")
        self.assertIn("경보 기한 초과", out)
        self.assertIn("담당자 수신 기록 미제출", out)
        self.assertEqual(report["records"][0]["areas"]["unusual_login"], "fix")

    def test_skipped_error_and_unobserved_event_do_not_prove_a_missed_notification(self):
        self.login["alarm"] = {"status": "skip"}
        self.role["event"] = {"status": "error"}
        self.gap["delivery"] = {}
        result, out, _ = self.review("missing")
        self.assertIn("시험 미실시", out)
        self.assertIn("시험 오류", out)
        self.assertNotIn("기한 초과", out)
        self.assertEqual(set(result["records"][0]["areas"].values()), {"missing"})

    def test_untriggered_gap_cannot_pass_or_fail(self):
        self.complete()
        self.gap["event"]["gap_seconds"] = 119
        self.gap["delivery"]["seconds"] = 200
        self.assertIn("경보 기준에 도달하기 전에", self.review("missing")[1])

    def test_wrong_recipient_event_or_stream_cannot_supply_credit(self):
        self.complete()
        self.login["delivery"]["recipient"] = 99
        self.role["alarm"]["id"] = 101
        self.gap["event"]["stream"] = 32
        result, _, _ = self.review("conflict")
        self.assertEqual(set(result["records"][0]["areas"].values()), {"conflict"})

    def test_role_audit_subject_target_and_outcome_are_bound_to_the_event(self):
        self.complete()
        for field, value in (("actor", 98), ("target", 98), ("result", "revoked")):
            with self.subTest(field=field):
                original = self.role["event"][field]
                self.role["event"][field] = value
                self.review("conflict")
                self.role["event"][field] = original
        del self.role["event"]["target"]
        self.review("missing")

    def test_receipt_order_and_threshold_conflicts(self):
        self.complete()
        self.login["delivery"]["seconds"] = 7
        self.role["alarm"].update(status="absent", seconds=60)
        self.gap["alarm"]["seconds"] = 119
        result, _, _ = self.review("conflict")
        self.assertEqual(set(result["records"][0]["areas"].values()), {"conflict"})

    def test_repeated_receipt_disqualifies_both_and_keeps_an_independent_failure(self):
        self.login["delivery"]["receipt"] = 502
        self.gap["delivery"]["seconds"] = 181
        report, out, _ = self.review("fix")
        self.assertEqual(out.count("수신 증빙 번호 중복"), 2)
        self.assertEqual(
            report["records"][0]["areas"],
            {"unusual_login": "conflict", "role_change": "conflict", "audit_gap": "fix"},
        )

    def test_reused_id_or_absence_with_receipt_is_a_conflict(self):
        self.policy["drills"]["unusual_login"]["id"] = 102
        self.gap["delivery"].update(seconds=181, receipt=444)
        report, _, _ = self.review("conflict")
        self.assertEqual(set(report["records"][0]["areas"].values()), {"conflict"})

    def test_incomplete_approval_or_positive_receipt(self):
        self.complete()
        del self.login["delivery"]["receipt"]
        del self.policy["drills"]["role_change"]["max_seconds"]
        del self.policy["drills"]["audit_gap"]
        report, _, _ = self.review("missing")
        self.assertEqual(set(report["records"][0]["areas"].values()), {"missing"})

    def test_alternate_run_failure_contradicts_only_the_corresponding_pass(self):
        self.complete()
        other = deepcopy(self.row)
        other["run"] = "unconfirmed"
        other["drills"] = {"role_change": other["drills"]["role_change"]}
        other["drills"]["role_change"]["delivery"].update(seconds=65, receipt=808)
        self.rows.append(other)
        report, _, ledger = self.review("conflict")
        self.assertEqual(report["records"][0]["conflicts"], {"role_change": [2]})
        self.assertNotIn("alerts.role_change", {item["topic"] for item in ledger["history"]["items"]})

    def test_only_bound_execution_counts_and_duplicate_rows_cannot_pass(self):
        self.complete()
        self.row["run"] = "unknown"
        self.assertIsNone(self.review("unverified")[0]["evidence"])
        self.row["build"] = 41
        self.review("retest")
        self.row.update(run=PRIVATE, build=42)
        self.rows.append(deepcopy(self.row))
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_access_checks_cannot_replace_a_missing_policy_or_drill(self):
        self.files.update(samples("project"))
        self.files.pop("alerts-checks.json")
        result, _, ledger = self.review("missing")
        self.assertIsNone(result["evidence"])
        for code in ("02", "03", "12"):
            self.assertEqual(ledger["project"]["areas"][code]["tasks"][-1]["status"], "planned")
        self.files.pop("alerts-policy.json")
        self.files["alerts-checks.json"] = {"project": "demo-quotes", "results": self.rows}
        self.assertIsNone(self.review("missing")[0]["evidence"])

    def test_invalid_fields_and_numbers_stop_without_echoing_raw_input(self):
        for field, value in (
            ("seconds", True),
            ("seconds", -1),
            ("status", PRIVATE),
            ("raw", PRIVATE),
            ("receipt", 0),
        ):
            with self.subTest(field=field):
                original = self.login["delivery"]
                self.login["delivery"] = {**original, field: value}
                self.review("invalid")
                self.login["delivery"] = original
        self.policy["drills"]["audit_gap"]["min_gap_seconds"] = 181
        self.review("invalid")

    def test_no_alert_can_clear_a_missing_independent_control(self):
        self.files["project-scope.json"] = samples("project")["project-scope.json"]
        self.complete()
        _, _, ledger = self.review("verified")
        for code in ("02", "03", "12"):
            area = ledger["project"]["areas"][code]
            self.assertEqual(area["status"], "pending")
            self.assertEqual(area["tasks"][-1]["status"], "verified")
