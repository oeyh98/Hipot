"""Local privacy alert drills. No requests, payloads or recipients leave the test."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from hipot_volume import assess_volume, first_crossing  # noqa: E402


class VolumeTests(ReviewCase):
    section = "volume"

    def setUp(self):
        self.files = samples("volume")
        self.policy = self.files["volume-policy.json"]
        self.checks = self.files["volume-checks.json"]
        self.case = self.policy["case"]
        self.row = self.checks["results"][0]
        self.event = self.row["event"]
        self.requests = self.event["requests"]
        self.alarm = self.row["alarm"]
        self.delivery = self.row["delivery"]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.case["subject"] = self.delivery["receipt"] = 91033781
        for request in self.requests:
            if request["subject"] == 41:
                request["subject"] = 91033781

    def fixed(self):
        self.delivery["seconds"] = 95

    def assess(self):
        return assess_volume(self.policy, self.checks, None)

    def test_window_keys_boundary_and_late_receipt(self):
        section, out, ledger = self.review("fix")
        record = section["records"][0]
        self.assertEqual(record["window"], dict(seconds=65, rows=120, requests=4, largest=40))
        self.assertEqual(record["timing"]["alarm"], dict(seconds=5, status="raised"))
        self.assertEqual(record["timing"]["delivery"], dict(seconds=42, status="received"))
        self.assertIn("담당자 수신 기한 초과", out)
        self.assertNotIn("경보 기한 초과", out)
        self.assertEqual([x["topic"] for x in ledger["history"]["items"]], ["volume.volume_alert"])
        self.assertNotIn("exports", ledger)
        self.assertNotIn("alerts", ledger)

    def test_reordering_and_later_activity_cannot_move_the_first_crossing(self):
        self.fixed()
        self.requests.append(dict(self.requests[-1], id=8, seconds=100, rows=80))
        self.case["request_count"] += 1
        self.requests.reverse()
        section, _, _ = self.review("verified")
        self.assertEqual(section["records"][0]["window"]["seconds"], 65)

    def test_threshold_equality_and_expired_reads_do_not_trigger(self):
        self.requests[-1]["rows"] = 0
        result, out, ledger = self.review("missing")
        self.assertIsNone(result["records"][0]["window"])
        self.assertIsNone(result["records"][0]["timing"])
        self.assertNotIn("담당자 수신 기한 초과", out)
        self.assertFalse(ledger["history"]["items"])
        self.case["window_seconds"] = 61
        self.assertEqual(self.assess().records[0]["window"]["seconds"], 60)

    def test_same_second_is_one_bucket_and_zero_reads_do_not_count(self):
        self.fixed()
        self.requests[:] = [
            dict(self.requests[0], id=n, seconds=65, rows=value)
            for n, value in enumerate((80, 0, 30, 20), 1)
        ]
        self.case.update(request_count=4, window_seconds=1)
        self.requests.reverse()
        record = self.review("verified")[0]["records"][0]
        self.assertEqual(record["window"], dict(seconds=65, rows=130, largest=80, requests=3))

    def test_sliding_window_matches_independent_brute_force(self):
        for seconds in ((0, 0, 0), (2, 0, 1), (0, 1, 2), (0, 1, 4), (4, 4, 1)):
            for counts in product((0, 1, 2, 4), repeat=3):
                rows = [dict(self.requests[0], seconds=t, rows=v) for t, v in zip(seconds, counts)]
                for width in (1, 2, 4):
                    case = dict(self.case, window_seconds=width, max_rows=3)
                    expected = None
                    for end in sorted(set(seconds)):
                        selected = [v for t, v in zip(seconds, counts) if end - width < t <= end and v]
                        if sum(selected) > 3:
                            expected = dict(
                                seconds=end,
                                rows=sum(selected),
                                requests=len(selected),
                                largest=max(selected),
                            )
                            break
                    self.assertEqual(first_crossing(rows, case), expected)

    def test_tenant_and_subject_are_both_required(self):
        for key, value in (("tenant", "B"), ("subject", 42)):
            old = self.requests[-1][key]
            self.requests[-1][key] = value
            self.assertEqual(self.assess().status, "missing")
            self.requests[-1][key] = old
        self.case["tenant"] = "B"
        self.review("missing")

    def test_single_large_request_cannot_prove_cumulative_detection(self):
        self.requests[-1]["rows"] = 101
        self.assertIn("단일 요청만으로 기준 초과", self.review("missing")[1])
        self.requests[-1]["rows"] = 100
        self.fixed()
        self.review("verified")

    def test_duplicate_out_of_scope_incomplete_or_missing_requests(self):
        for value in (2, 8):
            self.requests[0]["id"] = value
            self.assertEqual(self.assess().status, "conflict")
        self.requests[0]["id"] = 1
        for key in list(self.requests[0]):
            value = self.requests[0].pop(key)
            self.assertEqual(self.assess().status, "missing")
            self.requests[0][key] = value
        self.requests.pop(1)
        result, out, _ = self.review("missing")
        self.assertIn("요청 기록 6/7건", out)
        self.assertIsNone(result["records"][0]["timing"])

    def test_delivery_deadline_is_inclusive_and_measured_from_first_crossing(self):
        for alarm, delivery in product((64, 65, 70, 94, 95, 96), (64, 65, 70, 94, 95, 96)):
            self.alarm["seconds"], self.delivery["seconds"] = alarm, delivery
            if alarm < 65 or delivery < 65:
                expected = "fix" if max(alarm, delivery) > 95 else "conflict"
            elif delivery < alarm:
                expected = "conflict"
            elif delivery > 95:
                expected = "fix"
            else:
                expected = "verified"
            self.assertEqual(self.assess().status, expected, (alarm, delivery))

    def test_absence_requires_observation_until_deadline(self):
        self.delivery.pop("receipt")
        self.delivery.update(status="absent", seconds=94)
        section, out, _ = self.review("missing")
        self.assertIn("관찰 29초 · 기한 전 종료", out)
        self.assertEqual(section["records"][0]["timing"]["delivery"]["seconds"], 29)
        self.delivery["seconds"] = 95
        self.assertIn("담당자 기한 내 미수신", self.review("fix")[1])
        self.alarm.update(status="absent", seconds=95)
        self.assertIn("기한 내 경보 미발생", self.review("fix")[1])
        self.alarm["seconds"] = self.delivery["seconds"] = 64
        self.review("missing")

    def test_receipt_cannot_precede_alarm_or_overlap_confirmed_absence(self):
        self.fixed()
        self.alarm.update(status="absent", seconds=95)
        self.review("conflict")
        self.alarm["seconds"] = 94
        self.review("missing")
        self.alarm.update(status="raised", seconds=96)
        self.review("conflict")

    def test_matching_event_recipient_and_unique_receipt_required(self):
        self.fixed()
        for target in (self.event, self.alarm, self.delivery):
            target["id"] += 1
            self.assertEqual(self.assess().status, "conflict")
            target["id"] -= 1
        self.delivery["recipient"] += 1
        self.review("conflict")
        self.delivery["recipient"] -= 1
        self.delivery["status"] = "absent"
        self.review("conflict")
        self.delivery["status"] = "received"
        other = deepcopy(self.row)
        other["run"] = "other"
        self.checks["results"].append(other)
        self.review("conflict")

    def test_incomplete_or_errored_stages_do_not_pass(self):
        self.fixed()
        for item in (self.event, self.alarm, self.delivery):
            original = item["status"]
            for value in ("skip", "error"):
                item["status"] = value
                self.assertEqual(self.assess().status, "missing")
            item["status"] = original
            for key in list(item):
                value = item.pop(key)
                self.assertEqual(self.assess().status, "missing", key)
                item[key] = value
        self.delivery["seconds"] = 107
        self.row.pop("alarm")
        self.assertIn("담당자 수신 기한 초과", self.review("fix")[1])

    def test_missing_files_policy_mismatch_and_other_run(self):
        for key in list(self.files):
            value = self.files.pop(key)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[key] = value
        self.row["artifact"] = "older"
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row["artifact"] = self.policy["artifact"]
        self.row["run"] = "another"
        self.assertIsNone(self.review("unverified")[0]["evidence"])
        self.row["run"] = PRIVATE
        self.checks["results"].append(deepcopy(self.row))
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_another_run_can_dispute_but_never_replace_selected_results(self):
        other = deepcopy(self.row)
        other["run"] = "another"
        other["delivery"]["receipt"] = 99
        self.checks["results"].append(other)
        self.fixed()
        result, out, ledger = self.review("conflict")
        self.assertEqual(result["records"][0]["conflicts"], {"volume_alert": [2]})
        self.assertIn("확인 보류", out)
        self.assertFalse(ledger["history"]["items"])

    def test_unknown_or_identifying_fields_and_ambiguous_types_are_rejected(self):
        for target, key, value in (
            (self.event, "query", PRIVATE),
            (self.event, "requests", {}),
            (self.requests[0], "data", [PRIVATE]),
            (self.requests[0], "rows", False),
            (self.requests[0], "rows", -1),
            (self.requests[0], "subject", 0),
            (self.requests[0], "seconds", 1.5),
            (self.requests[0], "tenant", PRIVATE),
            (self.case, "window_seconds", 0),
            (self.case, "max_rows", True),
            (self.case, "request_count", 1),
            (self.case, "recipient", PRIVATE),
            (self.alarm, "status", "received"),
            (self.delivery, "seconds", -1),
            (self.row, "checks", {}),
        ):
            original = target.copy()
            target[key] = value
            self.review("invalid")
            target.clear()
            target.update(original)

    def test_volume_only_extends_privacy_and_preserves_other_checks(self):
        self.files.update(samples("project"))
        self.files.update(samples("exports"))
        self.files.update(samples("alerts"))
        _, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(
            [n for n, area in areas.items() for t in area["tasks"] if t["feature"] == "volume"], ["05"]
        )
        self.assertEqual(areas["05"]["status"], "fix")
        for section in ("exports", "alerts"):
            self.assertEqual(ledger[section]["status"], "fix")
