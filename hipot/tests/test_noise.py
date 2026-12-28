"""Compare optional redacted negative controls with the same run's positive drill."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from hipot_volume import assess_volume  # noqa: E402


class NoiseTests(ReviewCase):
    section = "volume"

    def setUp(self):
        self.files = samples("noise")
        self.policy = self.files["volume-policy.json"]
        self.checks = self.files["volume-checks.json"]
        self.row = self.checks["results"][0]
        self.controls = self.row["controls"]
        self.boundary = self.controls["at_limit"]
        self.tenants = self.controls["mixed_tenants"]
        self.users = self.controls["mixed_users"]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.users["observation"] = self.users["event"]["requests"][1]["subject"] = 91033781

    def fixed(self):
        self.tenants["alarm"].update(status="absent", seconds=50)
        self.tenants["delivery"].update(status="absent", seconds=50)
        self.tenants["delivery"].pop("receipt")
        self.users["delivery"]["seconds"] = 50

    def areas(self):
        return assess_volume(self.policy, self.checks, None).records[0]["areas"]

    def test_demo_distinguishes_alert_silence_false_alarm_and_short_observation(self):
        section, out, ledger = self.review("fix")
        record = section["records"][0]
        self.assertEqual(
            record["areas"],
            dict(
                volume_alert="verified", at_limit="verified", mixed_tenants="fix", mixed_users="missing"
            ),
        )
        data = record["controls"]["mixed_tenants"]
        self.assertEqual((data["peak"], data["combined"], data["observe_until"]), (70, 130, 50))
        self.assertEqual(data["alarm"]["seconds"], 24)
        self.assertIn("오경보 확인 · 경보 발생 24초 · 담당자 수신 26초", out)
        self.assertIn("담당자 수신 관찰 49초 · 기한 전 종료", out)
        self.assertEqual(
            {item["topic"] for item in ledger["history"]["items"]},
            {"volume.volume_alert", "volume.at_limit", "volume.mixed_tenants"},
        )

    def test_silence_requires_a_working_positive_drill(self):
        self.fixed()
        self.review("verified")
        for stage in ("event", "alarm", "delivery"):
            item = self.row.pop(stage)
            self.assertEqual(set(self.areas().values()), {"missing"})
            self.row[stage] = item
        self.row["delivery"]["seconds"] = 51
        report, _, ledger = self.review("fix")
        self.assertEqual(report["records"][0]["areas"]["at_limit"], "missing")
        self.assertEqual([x["topic"] for x in ledger["history"]["items"]], ["volume.volume_alert"])

    def test_real_false_alarm_survives_missing_positive_or_other_stage(self):
        self.row.pop("alarm")
        for name in ("delivery", "alarm"):
            item = self.tenants.pop(name)
            self.assertEqual(self.areas()["mixed_tenants"], "fix")
            self.tenants[name] = item
        self.tenants["alarm"]["seconds"] = 55
        self.tenants["delivery"]["seconds"] = 56
        self.assertIn("오경보 확인 · 경보 발생 55초", self.review("fix")[1])

    def test_duration_includes_last_request_and_deadline_for_each_channel(self):
        self.fixed()
        self.policy["controls"]["mixed_users"]["request_count"] = 3
        requests = self.users["event"]["requests"]
        requests.append(dict(requests[0], id=3, rows=0, seconds=92))
        requests.reverse()
        for alarm, delivery in product((50, 121, 122, 123), repeat=2):
            self.users["alarm"]["seconds"] = alarm
            self.users["delivery"]["seconds"] = delivery
            self.assertEqual(
                self.areas()["mixed_users"], "verified" if min(alarm, delivery) >= 122 else "missing"
            )

    def test_mixed_trials_isolate_only_the_intended_dimension(self):
        self.fixed()
        for name, key, value in (("mixed_users", "tenant", "B"), ("mixed_tenants", "subject", 42)):
            trial = self.controls[name]
            other = trial["event"]["requests"][1]
            other[key] = value
            self.assertEqual(self.areas()[name], "missing")
        self.boundary["event"]["requests"][0]["tenant"] = "B"
        self.assertEqual(self.areas()["at_limit"], "missing")

    def test_mixed_totals_must_overlap_and_strictly_exceed(self):
        self.fixed()
        a, b = self.tenants["event"]["requests"]
        a["seconds"] = 60
        b["seconds"] = 0
        self.tenants["alarm"]["seconds"] = self.tenants["delivery"]["seconds"] = 90
        self.assertEqual(self.areas()["mixed_tenants"], "missing")
        for second in (1, 60):
            b["seconds"] = second
            for rows, expected in [
                (0, "missing"),
                (30, "missing"),
                (31, "verified"),
                (100, "verified"),
                (101, "conflict"),
            ]:
                b["rows"] = rows
                self.assertEqual(self.areas()["mixed_tenants"], expected)

    def test_one_person_crossing_at_any_time_invalidates_negative_control(self):
        requests = self.tenants["event"]["requests"]
        self.policy["controls"]["mixed_tenants"]["request_count"] = 3
        for original in requests[:]:
            requests.append(dict(original, id=3, seconds=55, rows=50))
            self.assertEqual(self.areas()["mixed_tenants"], "conflict")
            requests.pop()
        self.policy["controls"]["mixed_tenants"]["request_count"] = 2
        self.assertEqual(self.areas()["mixed_tenants"], "fix")

    def test_boundary_requires_multiple_nonempty_reads_in_one_window(self):
        requests = self.boundary["event"]["requests"]
        for counts, expected in [
            ((0, 0, 0), "missing"),
            ((0, 100, 0), "missing"),
            ((1, 98, 0), "missing"),
            ((0, 99, 1), "verified"),
            ((20, 80, 1), "conflict"),
        ]:
            for request, rows in zip(requests, counts):
                request["rows"] = rows
            self.assertEqual(self.areas()["at_limit"], expected)
        requests[2].update(seconds=60, rows=20)
        self.boundary["alarm"]["seconds"] = self.boundary["delivery"]["seconds"] = 90
        self.assertEqual(self.areas()["at_limit"], "verified")

    def test_incomplete_or_duplicate_requests_cannot_classify_an_alarm(self):
        requests = self.tenants["event"]["requests"]
        r = requests.pop()
        self.assertEqual(self.areas()["mixed_tenants"], "missing")
        requests.append(r)
        r["id"] = 1
        self.assertEqual(self.areas()["mixed_tenants"], "conflict")
        r.pop("rows")
        self.assertEqual(self.areas()["mixed_tenants"], "missing")

    def test_shared_event_or_observation_ids_never_prove_silence(self):
        self.fixed()
        for other in (self.row["delivery"]["receipt"], self.tenants["observation"]):
            self.boundary["observation"] = other
            self.assertEqual(self.areas()["at_limit"], "conflict")
        self.boundary.pop("observation")
        self.assertEqual(self.areas()["at_limit"], "missing")
        self.boundary["observation"] = 802
        for other in (self.row["event"]["id"], self.users["event"]["id"]):
            self.policy["controls"]["at_limit"]["id"] = other
            self.assertEqual(self.areas()["at_limit"], "conflict")
            if other == self.row["event"]["id"]:
                self.assertEqual(self.areas()["volume_alert"], "conflict")
                self.assertNotIn("verified", self.areas().values())

    def test_wrong_event_recipient_or_missing_field_never_passes(self):
        self.fixed()
        for key in ("event", "alarm", "delivery"):
            record = self.boundary[key]
            for field in list(record):
                value = record.pop(field)
                self.assertEqual(self.areas()["at_limit"], "missing")
                record[field] = value
            for field in ("id", "recipient"):
                if field in record:
                    record[field] += 1
                    self.assertEqual(self.areas()["at_limit"], "conflict")
                    record[field] -= 1
            for state in ("skip", "error"):
                old = record["status"]
                record["status"] = state
                self.assertEqual(self.areas()["at_limit"], "missing")
                record["status"] = old
        self.boundary["delivery"]["receipt"] = 134
        self.assertEqual(self.areas()["at_limit"], "conflict")

    def test_timing_conflicts_are_not_reported_as_false_alarms(self):
        self.tenants["delivery"]["seconds"] = 23
        self.assertEqual(self.areas()["mixed_tenants"], "conflict")
        self.tenants["alarm"].update(status="absent", seconds=23)
        self.assertEqual(self.areas()["mixed_tenants"], "conflict")
        self.tenants["alarm"].update(status="raised", seconds=0)
        self.tenants["event"]["requests"][0]["seconds"] = 1
        self.tenants.pop("delivery")
        self.assertEqual(self.areas()["mixed_tenants"], "conflict")

    def test_missing_or_unapproved_controls_are_not_skipped(self):
        self.fixed()
        approval = self.policy.pop("controls")
        self.review("missing")
        self.policy["controls"] = approval
        self.row.pop("controls")
        self.review("missing")
        self.row["controls"] = {"at_limit": self.boundary}
        self.assertEqual(self.areas()["mixed_users"], "missing")
        self.files.pop("volume-policy.json")
        self.review("missing")

    def test_unrelated_run_cannot_expand_legacy_scope(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(run="other", artifact="foreign")
        other["delivery"]["receipt"] += 10
        self.checks["results"].append(other)
        self.row.pop("controls")
        self.policy.pop("controls")
        section, _, _ = self.review("verified")
        self.assertEqual(section["records"][0]["areas"], {"volume_alert": "verified"})

    def test_disputed_positive_cannot_vouch_for_any_negative_control(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(run="previous")
        other.pop("controls")
        other["delivery"].update(receipt=900, seconds=60)
        self.checks["results"].append(other)
        section, _, ledger = self.review("conflict")
        record = section["records"][0]
        self.assertEqual(set(record["conflicts"]), set(record["areas"]))
        self.assertFalse(ledger["history"]["items"])

    def test_disputed_control_only_holds_its_own_result(self):
        other = deepcopy(self.row)
        other.update(run="previous")
        other["delivery"]["receipt"] = 900
        for control in other["controls"].values():
            control["observation"] += 10
        self.checks["results"].append(other)
        self.fixed()
        section, _, ledger = self.review("conflict")
        self.assertEqual(section["records"][0]["conflicts"], {"mixed_tenants": [2]})
        self.assertEqual(len(ledger["history"]["items"]), 3)

    def test_controls_belong_to_only_the_privacy_area(self):
        self.files.update(samples("project"))
        _, _, ledger = self.review("fix")
        tasks = [
            (key, task["status"])
            for key, area in ledger["project"]["areas"].items()
            for task in area["tasks"]
            if task["feature"] == "volume"
        ]
        self.assertEqual(
            tasks, [("05", "verified"), ("05", "verified"), ("05", "fix"), ("05", "missing")]
        )
        self.files.pop("volume-checks.json")
        self.assertIsNone(self.review("missing")[0]["evidence"])

    def test_unknown_keys_private_data_and_non_integer_ids_are_rejected(self):
        for item, key, value in (
            (self.policy, "controls", []),
            (self.row, "controls", None),
            (self.policy["controls"]["at_limit"], "max_rows", 1000),
            (self.policy["controls"]["at_limit"], "request_count", 1),
            (self.controls, PRIVATE, {}),
            (self.users, "observation", False),
            (self.users, "note", PRIVATE),
            (self.tenants["event"]["requests"][0], "query", PRIVATE),
            (self.tenants["event"]["requests"][0], "rows", -2),
            (self.boundary["delivery"], "recipient", PRIVATE),
        ):
            old = item.copy()
            item[key] = value
            self.review("invalid")
            item.clear()
            item.update(old)
