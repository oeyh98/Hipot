"""Exercise synthetic audit collection and backfill through the saved review contract."""

from copy import deepcopy
from itertools import combinations
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from hipot_evidence import Area  # noqa: E402
from hipot_recovery import backfill  # noqa: E402


class RecoveryTests(ReviewCase):
    section = "alerts"

    def setUp(self):
        self.files = samples("recovery")
        self.policy = self.files["alerts-policy.json"]
        self.rows = self.files["alerts-checks.json"]["results"]
        self.row = self.rows[0]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.settings = self.policy["recovery"]
        self.recovery = self.row["recovery"]
        self.probe = self.recovery["collection"]
        self.replay = self.recovery["backfill"]
        self.event = self.row["drills"]["audit_gap"]["event"]
        self.replay["receipt"] = 91033781

    def check(self, status, collection, replay):
        result, out, ledger = self.review(status)
        record = result["records"][0]
        for name, expected in (("collection", collection), ("backfill", replay)):
            self.assertEqual(record["areas"][name], expected)
        return record["recovery"]["backfill"], out, ledger

    def test_resumed_collection_and_incomplete_replay_are_independent(self):
        data, out, ledger = self.check("restore", "verified", "restore")
        self.assertIn("수집 확인 158초", out)
        self.assertIn("누락 4건 · 보충 3건 · 잔여 1건", out)
        self.assertIsNone(data["unrecoverable"])
        self.assertEqual(
            [v["topic"] for v in ledger["history"]["items"] if v["state"] == "open"],
            ["alerts.backfill"],
        )

    def test_accepted_zero_counts_and_reordered_intact_records(self):
        self.replay["before"] = self.settings["expected"]
        self.replay["after"] = list(reversed(self.replay["before"]))
        data, _, _ = self.check("verified", "verified", "verified")
        self.assertEqual((data["initial_missing"], data["restored"], data["remaining"]), (0, 0, 0))
        self.settings["expected"] = self.replay["before"] = self.replay["after"] = []
        self.assertEqual(self.check("verified", "verified", "verified")[0]["expected"], 0)

    def test_empty_and_omitted_before_are_distinct(self):
        self.replay["before"] = []
        data, _, _ = self.check("restore", "verified", "restore")
        self.assertEqual(data["initial_missing"], 6)
        del self.replay["before"]
        data, out, _ = self.check("missing", "verified", "missing")
        self.assertNotIn("remaining", data)
        self.assertNotIn("잔여 0건", out)

    def test_absence_requires_full_observation_even_if_backfill_finished(self):
        self.replay["after"].append(703)
        self.probe.update(status="absent", seconds=174)
        self.check("missing", "missing", "verified")
        self.probe["seconds"] = 175
        self.check("restore", "restore", "verified")

    def test_early_or_unrelated_probe_does_not_erase_an_independent_gap(self):
        for values in (
            {"sent_seconds": 149},
            {"seconds": 154},
            {"probe": 999},
            {"id": 104},
            {"stream": 32},
        ):
            with self.subTest(values=values):
                self.recovery["collection"] = dict(self.probe, **values)
                self.check("restore", "conflict", "restore")
        self.recovery["collection"] = self.probe
        self.probe["probe"] = self.settings["probe"] = 701
        self.check("restore", "conflict", "restore")

    def test_gap_and_event_must_match(self):
        self.event["gap_seconds"] = 151
        self.check("conflict", "conflict", "conflict")
        self.event.update(gap_seconds=150, status="error")
        self.check("missing", "missing", "missing")

    def test_wrong_snapshot_scope_duplicate_and_missing_existing_record(self):
        for values in (
            {"gap_seconds": 149},
            {"id": 108},
            {"stream": 32},
            {"before": [701, 701]},
            {"after": [701, 702, 704, 705, 706, 706]},
            {"after": [701, 702, 703, 704, 705, 799]},
            {"after": [701, 702, 703, 704, 705]},
        ):
            with self.subTest(values=values):
                self.recovery["backfill"] = dict(self.replay, **values)
                data, _, _ = self.check("conflict", "verified", "conflict")
                self.assertNotIn("remaining", data)

    def test_records_reported_unrecoverable_remain_outstanding(self):
        self.replay["unrecoverable"] = [703]
        data, out, _ = self.check("restore", "verified", "restore")
        self.assertEqual(data["unrecoverable"], 1)
        self.assertIn("복구 불가로 보고된 기록 1건", out)
        self.replay["after"].append(703)
        data, _, _ = self.check("conflict", "verified", "conflict")
        self.assertIsNone(data["unrecoverable"])

    def test_partial_skipped_and_error_are_not_zero_counts(self):
        self.probe["status"] = "skip"
        for state in ("skip", "partial", "error"):
            self.replay["status"] = state
            data, out, _ = self.check("missing", "missing", "missing")
            self.assertNotIn("remaining", data)
            self.assertNotIn("누락 4건", out)

    def test_duplicate_receipts_across_alerts_and_recovery_are_not_credited(self):
        self.probe["receipt"] = self.replay["receipt"]
        self.check("conflict", "conflict", "conflict")
        self.probe["receipt"] = 503
        self.replay["after"].append(703)
        _, _, ledger = self.check("conflict", "conflict", "verified")
        self.assertEqual(ledger["alerts"]["records"][0]["areas"]["audit_gap"], "conflict")

    def test_missing_approval_or_missing_receipts_never_pass(self):
        del self.row["recovery"]
        self.check("missing", "missing", "missing")
        self.row["recovery"] = self.recovery
        del self.policy["recovery"]
        self.check("missing", "missing", "missing")

    def test_older_recovery_row_cannot_expand_an_alert_only_review(self):
        unrelated = dict(self.row, build=41, drills={})
        del self.policy["recovery"], self.row["recovery"]
        self.rows.append(unrelated)
        report, out, _ = self.review("verified")
        self.assertNotIn("recovery", report["records"][0])
        self.assertNotIn("잔여", out)

    def test_explicit_partial_list_cannot_hide_known_loss(self):
        self.replay.update(after=[701, 706], unrecoverable=[702, 702])
        data, out, _ = self.check("restore", "verified", "restore")
        self.assertEqual(data["remaining"], 4)
        self.assertIsNone(data["unrecoverable"])
        self.assertIn("복구 불가 목록과 잔여 기록 충돌", out)

    def test_alert_failure_remains_open_after_collection_and_replay(self):
        self.row["drills"]["audit_gap"]["delivery"]["seconds"] = 181
        self.replay["after"].append(703)
        _, _, ledger = self.check("fix", "verified", "verified")
        self.assertEqual(ledger["alerts"]["records"][0]["areas"]["audit_gap"], "fix")

    def test_project_uses_two_separate_recovery_tasks(self):
        self.files["project-scope.json"] = samples("project")["project-scope.json"]
        _, _, ledger = self.check("restore", "verified", "restore")
        area = ledger["project"]["areas"]["12"]
        self.assertEqual(area["status"], "restore")
        self.assertEqual(
            [task["status"] for task in area["tasks"] if task["feature"] == "recovery"],
            ["verified", "restore"],
        )

    def test_alternate_failed_run_blocks_only_the_disputed_pass(self):
        other = deepcopy(self.row)
        other["run"] = "unconfirmed"
        other.pop("drills")
        other["drills"] = {"audit_gap": {"event": self.event}}
        other["recovery"].pop("collection")
        other["recovery"]["backfill"]["receipt"] = 981
        self.rows.append(other)
        self.replay["after"].append(703)
        report, out, _ = self.review("conflict")
        self.assertEqual(report["records"][0]["conflicts"], {"backfill": [2]})
        self.assertIn("중단 구간 로그 복구 · 검사 기록 충돌", out)

    def test_same_size_different_records_do_not_leak_identifiers(self):
        self.replay.update(receipt=505, after=[701, 702, 703, 704, 705, 91033781])
        self.check("conflict", "verified", "conflict")

    def test_invalid_payloads_never_echo_input(self):
        for values in (
            {"before": [True]},
            {"after": None},
            {"status": PRIVATE},
            {"raw": PRIVATE},
            {"receipt": -1},
        ):
            self.recovery["backfill"] = dict(self.replay, **values)
            self.review("invalid")
        self.recovery["backfill"] = self.replay
        self.settings["expected"].append(701)
        self.review("invalid")

    def test_set_counts_for_every_pair_of_small_snapshots(self):
        expected = frozenset(range(1, 6))
        subsets = [list(items) for size in range(6) for items in combinations(expected, size)]
        for before in subsets:
            for after in subsets:
                area = Area("backfill")
                data = backfill(
                    area, self.settings, dict(self.replay, before=before, after=after), expected
                )
                if set(before) - set(after):
                    self.assertEqual(area.status, "conflict")
                    self.assertNotIn("remaining", data)
                else:
                    self.assertEqual(data["initial_missing"], len(expected - set(before)))
                    self.assertEqual(data["restored"], len(set(after) - set(before)))
                    self.assertEqual(data["remaining"], len(expected - set(after)))
                    self.assertEqual(area.status, "verified" if set(after) == expected else "restore")
