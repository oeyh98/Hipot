"""Verify the redacted change, alarm and delivery as different observations."""

from copy import deepcopy
from itertools import product
import json
import sys

from test_features import PRIVATE, ROOT, ReviewCase, samples

sys.path.insert(0, str(ROOT / "scripts"))
from hipot_sharing import assess_sharing  # noqa: E402


class GrantAlertTests(ReviewCase):
    section = "sharing"

    def setUp(self):
        self.files = samples("grants")
        self.policy = self.files["sharing-policy.json"]
        self.data = self.files["sharing-checks.json"]
        self.row = self.data["results"][0]
        self.plan = self.policy["grant_alert"]
        self.drill = self.row["grant_alert"]
        self.event = self.drill["event"]
        self.alarm = self.drill["alarm"]
        self.delivery = self.drill["delivery"]
        self.delivery["receipt"] = 91033781
        self.policy["run"] = self.row["run"] = PRIVATE

    def record(self):
        return assess_sharing(self.policy, self.data, None).records[0]

    def fixed(self):
        self.alarm["grants"] = deepcopy(self.plan["added"])
        self.delivery["seconds"] = 40

    def test_misdirected_grant_and_late_delivery_are_separate_from_authorization(self):
        for grant in self.alarm["grants"]:
            if grant["service"] == "reports":
                grant["tenant"] = PRIVATE
        section, out, ledger = self.review("fix")
        record = section["records"][0]
        self.assertEqual(
            record["areas"],
            dict(input="excluded", files="excluded", integration="verified", grant_alert="fix"),
        )
        info = record["grant_alert"]
        self.assertEqual(info["counts"], dict(added=2, matched=1, omitted=1, unexpected=1))
        self.assertEqual(
            info["timing"],
            dict(
                max_seconds=30,
                alarm=dict(status="raised", seconds=4),
                delivery=dict(status="received", seconds=42),
            ),
        )
        self.assertIn("누락된 시험 권한 2번 · 두 권한의 차이 · 고객사", out)
        self.assertIn("담당자 수신 기한 초과", out)
        self.assertFalse(info["incomplete"])
        self.assertEqual(len(section["actions"]), 2)
        for text in ("company-a", "company-b", "crm", "reports"):
            self.assertNotIn(text, json.dumps(ledger) + out)

    def test_authorization_failure_survives_a_correct_alert(self):
        self.fixed()
        self.policy["grants"].pop()
        report, out, _ = self.review("fix")
        self.assertIn("미승인 연동 권한 1건", out)
        self.assertEqual(report["records"][0]["areas"]["grant_alert"], "verified")
        self.row.pop("grant_alert")
        self.assertEqual(self.record()["areas"]["grant_alert"], "missing")
        self.assertEqual(self.record()["areas"]["integration"], "fix")

    def test_alarm_compares_exact_triples_independent_of_order(self):
        self.fixed()
        self.row["grants"].reverse()
        self.event["grants"].reverse()
        self.plan["added"].reverse()
        self.review("verified")
        for field, label in (("tenant", "고객사"), ("service", "서비스"), ("operation", "작업")):
            a, b = self.alarm["grants"]
            a[field], b[field] = b[field], a[field]
            record = self.record()
            self.assertEqual(
                record["grant_alert"]["counts"], dict(added=2, matched=0, omitted=2, unexpected=2)
            )
            self.assertEqual(record["areas"]["grant_alert"], "fix")
            self.assertNotIn("두 권한의 차이", str(record))
            b[field] = a[field]
            self.assertIn("두 권한의 차이 · " + label, self.record()["grant_alert"]["notes"])
            self.alarm["grants"] = deepcopy(self.event["grants"])

    def test_an_empty_alarm_payload_differs_from_no_contents_or_an_old_grant(self):
        self.fixed()
        self.alarm["grants"].extend(self.drill["before"])
        self.assertEqual(self.record()["grant_alert"]["counts"]["unexpected"], 1)
        self.alarm["grants"] = []
        self.assertEqual(self.record()["outcome"], "fix")
        self.assertEqual(self.record()["grant_alert"]["counts"]["omitted"], 2)
        self.alarm.pop("grants")
        record = self.record()
        self.assertEqual(record["outcome"], "missing")
        self.assertIsNone(record["grant_alert"]["counts"])
        self.delivery["seconds"] = 41
        self.assertEqual(self.record()["outcome"], "fix")
        self.assertTrue(self.record()["grant_alert"]["incomplete"])

    def test_grants_require_a_real_delta_and_an_independent_event(self):
        self.fixed()
        before = self.drill["before"]
        self.drill["before"] = deepcopy(self.row["grants"])
        self.assertEqual(self.record()["outcome"], "missing")
        self.drill["before"] = []
        self.assertEqual(self.record()["outcome"], "conflict")
        self.row["grants"].pop(0)
        self.assertEqual(self.record()["outcome"], "verified")
        self.drill["before"] = before
        self.assertEqual(self.record()["outcome"], "conflict")
        self.row["grants"].extend(before)
        for group in (self.event["grants"], self.plan["added"]):
            grant = group.pop()
            record = self.record()
            self.assertEqual(record["areas"]["grant_alert"], "conflict")
            self.assertIsNone(record["grant_alert"]["timing"])
            group.append(grant)

    def test_missing_evidence_never_becomes_a_pass(self):
        self.fixed()
        for target, keys in (
            (self.policy, ["grant_alert"]),
            (self.plan, ["id", "max_seconds", "recipient"]),
            (self.row, ["grant_alert", "grants"]),
            (self.drill, ["before", "event", "alarm", "delivery"]),
            (self.event, ["id", "seconds", "status", "grants"]),
            (self.alarm, ["id", "seconds", "status", "grants"]),
            (self.delivery, ["id", "seconds", "status", "receipt", "recipient"]),
        ):
            for key in keys:
                original = target.pop(key)
                self.assertEqual(self.record()["areas"]["grant_alert"], "missing", key)
                target[key] = original
        for stage in (self.event, self.alarm, self.delivery):
            original = stage["status"]
            for status in ("skip", "error"):
                stage["status"] = status
                self.assertEqual(self.record()["areas"]["grant_alert"], "missing")
            stage["status"] = original

    def test_deadline_includes_boundary_from_grant_time_not_alarm_time(self):
        self.fixed()
        for alarm, received in product((9, 10, 11, 39, 40, 41), (9, 10, 11, 39, 40, 41, 42)):
            self.alarm["seconds"], self.delivery["seconds"] = alarm, received
            status = "verified" if received <= 40 else "fix"
            if min(alarm, received) < 10:
                # A bad timestamp does not invalidate an independent, late observation.
                status = "fix" if max(alarm, received) > 40 else "conflict"
            elif received < alarm:
                status = "conflict"
            record = self.record()
            self.assertEqual(record["outcome"], status, (alarm, received))
            self.assertEqual(record["grant_alert"]["incomplete"], alarm < 10 or received < alarm)
        self.alarm["seconds"] = 9
        self.delivery["seconds"] = 10
        self.assertIn("권한 부여 전 경보 기록", str(self.record()["grant_alert"]["notes"]))

    def test_absence_before_deadline_is_unknown_missing_after_deadline_requires_action(self):
        self.fixed()
        self.delivery.pop("receipt")
        self.delivery.update(status="absent", seconds=39)
        self.assertEqual(self.record()["outcome"], "missing")
        self.delivery["seconds"] = 40
        self.assertEqual(self.record()["outcome"], "fix")
        self.alarm.pop("grants")
        self.alarm.update(status="absent", seconds=40)
        record = self.record()
        self.assertIn("기한 내 경보 미발생", record["grant_alert"]["notes"])
        self.assertIn("담당자 기한 내 미수신", record["grant_alert"]["notes"])
        self.assertIsNone(record["grant_alert"]["counts"])
        self.delivery.update(status="received", receipt=50)
        self.assertEqual(self.record()["outcome"], "conflict")

    def test_wrong_event_or_recipient_and_duplicate_receipts_cannot_pass(self):
        self.fixed()
        for record, key in (
            (self.event, "id"),
            (self.alarm, "id"),
            (self.delivery, "id"),
            (self.delivery, "recipient"),
        ):
            old = record[key]
            record[key] = 991
            self.assertEqual(self.record()["outcome"], "conflict")
            record[key] = old
        self.data["results"].append(dict(self.row, run="different"))
        self.assertEqual(self.review("conflict")[0]["records"][0]["areas"]["integration"], "verified")

    def test_a_known_content_failure_remains_when_delivery_is_inconclusive(self):
        self.delivery["recipient"] = 800
        section, out, _ = self.review("fix")
        record = section["records"][0]
        self.assertIn("승인한 수신 담당자 불일치", out)
        self.assertTrue(record["grant_alert"]["incomplete"])
        self.assertIsNone(record["grant_alert"]["timing"]["delivery"])
        self.assertEqual(record["grant_alert"]["counts"]["omitted"], 1)

    def test_foreign_failure_disputes_only_the_selected_alert_and_suppresses_rollup(self):
        other = deepcopy(self.row)
        other.update(run="other")
        other["grant_alert"]["delivery"]["receipt"] = 707
        self.data["results"].append(other)
        self.fixed()
        section, out, ledger = self.review("conflict")
        record = section["records"][0]
        self.assertEqual(record["conflicts"], {"grant_alert": [2]})
        self.assertIsNone(record["grant_alert"]["counts"])
        self.assertNotIn("경보 내용 일치", out)
        self.assertEqual([i["topic"] for i in ledger["history"]["items"]], ["sharing.integration"])
        other["artifact"] = "another"
        self.review("verified")
        self.policy.pop("grant_alert")
        self.row.pop("grant_alert")
        self.assertNotIn("grant_alert", self.record())

    def test_scope_bound_to_app_build_run_and_unique_record(self):
        self.fixed()
        for key, value, status in (
            ("app", "other", "retest"),
            ("artifact", "other", "retest"),
            ("run", "other", "unverified"),
        ):
            old = self.row[key]
            self.row[key] = value
            self.assertIsNone(self.review(status)[0]["evidence"])
            self.row[key] = old
        self.data["results"].append(deepcopy(self.row))
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_invalid_or_unredacted_fields_and_duplicates_are_rejected(self):
        for target, key, value in (
            (self.policy, "grant_alert", []),
            (self.plan, "max_seconds", 0),
            (self.plan, "added", []),
            (self.plan, "recipient", True),
            (self.plan, "added", self.plan["added"] * 2),
            (self.row, "grant_alert", None),
            (self.drill, "before", None),
            (self.drill, "verified", True),
            (self.event, "seconds", -1),
            (self.event, "status", "received"),
            (self.alarm, "seconds", 0.5),
            (self.alarm["grants"][0], "access_token", PRIVATE),
            (self.delivery, "receipt", PRIVATE),
            (self.drill, "before", self.drill["before"] * 2),
            (self.delivery, "raw", PRIVATE),
        ):
            before = target.copy()
            target[key] = value
            self.review("invalid")
            target.clear()
            target.update(before)

    def test_scope_inventory_and_unused_integration_do_not_certify_a_clean_alert(self):
        self.fixed()
        inventory = samples("project")["project-scope.json"]
        self.files["project-scope.json"] = inventory
        ledger = self.review("verified")[2]
        self.assertEqual(ledger["project"]["areas"]["07"]["status"], "conflict")
        self.assertNotIn("sharing.grant_alert", [item["topic"] for item in ledger["history"]["items"]])
        inventory["features"]["integration"] = "used"
        inventory["exclusions"].pop("integration")
        ledger = self.review("verified")[2]
        tasks = ledger["project"]["areas"]["07"]["tasks"]
        self.assertEqual(len(tasks), 2)
        self.assertTrue(all(t["status"] == "verified" for t in tasks))
        self.assertIn("신규 권한 경보", tasks[1]["note"])
        self.policy["features"]["integration"] = "unused"
        self.assertEqual(self.record()["areas"]["grant_alert"], "conflict")
