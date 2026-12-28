"""Download alerts use only approved synthetic file aliases and elapsed times."""

from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

from test_features import PRIVATE, ReviewCase, samples

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_downloads import assess_downloads, first_crossing  # noqa: E402


class DownloadsTests(ReviewCase):
    section = "downloads"

    def setUp(self):
        self.files = samples("downloads")
        self.policy = self.files["downloads-policy.json"]
        self.checks = self.files["downloads-checks.json"]
        self.row = self.checks["results"][0]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.cases = self.policy["drills"]
        self.repeat = self.row["drills"]["download_repeat"]
        self.distinct = self.row["drills"]["download_distinct"]
        self.requests = self.distinct["event"]["requests"]
        self.cases["download_repeat"]["file"] = self.repeat["delivery"]["receipt"] = 91033781
        for request in self.repeat["event"]["requests"]:
            if request["file"] == 1:
                request["file"] = 91033781

    def record(self):
        return assess_downloads(self.policy, self.checks, None).records[0]

    def fixed(self):
        self.distinct["delivery"]["seconds"] = 100

    def test_repeat_and_distinct_use_separate_windows_and_receipts(self):
        section, out, ledger = self.review("fix")
        row = section["records"][0]
        self.assertEqual(row["areas"], dict(download_repeat="verified", download_distinct="fix"))
        self.assertEqual(row["windows"]["download_repeat"], dict(seconds=65, downloads=3, files=1))
        self.assertEqual(row["windows"]["download_distinct"], dict(seconds=70, downloads=4, files=3))
        self.assertEqual(row["timing"]["download_repeat"]["delivery"]["seconds"], 25)
        self.assertEqual(row["timing"]["download_distinct"]["delivery"]["seconds"], 42)
        self.assertEqual(out.count("담당자 수신 기한 초과"), 1)
        self.assertNotIn("requests", row)
        self.assertNotIn("volume", ledger)
        self.assertNotIn("alerts", ledger)

    def test_equality_denials_expiration_and_other_scopes_cannot_trigger(self):
        for field, value in (
            ("tenant", "B"),
            ("subject", 42),
            ("result", "denied"),
            ("file", 3),
            ("seconds", 85),
        ):
            for drill, part in ((self.repeat, "download_repeat"), (self.distinct, "download_distinct")):
                last = drill["event"]["requests"][-1]
                original = last[field]
                last[field] = value
                row = self.record()
                self.assertIsNone(row["windows"][part], (part, field))
                self.assertIsNone(row["timing"][part])
                self.assertEqual(row["areas"][part], "missing")
                last[field] = original

    def test_reordering_ties_and_later_downloads_do_not_move_the_first_crossing(self):
        self.fixed()
        self.requests[-2].update(seconds=70, file=5)
        self.requests.append(dict(self.requests[-1], seconds=71, file=6, id=9))
        self.cases["download_distinct"]["request_count"] += 1
        self.requests.reverse()
        self.repeat["event"]["requests"].reverse()
        row = self.review("verified")[0]["records"][0]
        self.assertEqual(row["windows"]["download_distinct"], dict(seconds=70, downloads=4, files=4))

    def test_windows_match_independent_enumeration(self):
        for part, case in self.cases.items():
            for times in ((0, 0, 0, 0), (1, 0, 2, 3), (0, 1, 1, 2), (0, 1, 3, 4)):
                for files in product((1, 2, 3), repeat=4):
                    requests = [dict(self.requests[0], seconds=t, file=f) for t, f in zip(times, files)]
                    for width in (1, 2, 4):
                        config = dict(case, window_seconds=width)
                        if part == "download_repeat":
                            config["file"] = 1
                        expected = None
                        for end in sorted(set(times)):
                            active = [f for t, f in zip(times, files) if end - width < t <= end]
                            if part == "download_repeat":
                                active = [f for f in active if f == 1]
                                count = len(active)
                            else:
                                count = len(set(active))
                            if count > 2:
                                expected = dict(
                                    seconds=end, downloads=len(active), files=len(set(active))
                                )
                                break
                        self.assertEqual(first_crossing(requests, config), expected)

    def test_skipped_incomplete_or_ambiguous_sequences_cannot_time_an_alert(self):
        for field, value, outcome in (
            ("id", 7, "conflict"),
            ("id", 9, "conflict"),
            ("result", "skip", "missing"),
            ("result", "error", "missing"),
        ):
            old = self.requests[0][field]
            self.requests[0][field] = value
            row = self.record()
            self.assertEqual(row["areas"]["download_distinct"], outcome)
            self.assertIsNone(row["timing"]["download_distinct"])
            self.requests[0][field] = old
        for field in list(self.requests[0]):
            old = self.requests[0].pop(field)
            self.assertEqual(self.record()["outcome"], "missing")
            self.requests[0][field] = old
        self.requests.pop(0)
        _, out, ledger = self.review("missing")
        self.assertIn("요청 기록 7/8건", out)
        self.assertNotIn("담당자 수신 기한 초과", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"]], ["downloads.download_repeat"]
        )

    def test_receipt_deadline_is_inclusive_and_absence_needs_complete_observation(self):
        self.fixed()
        self.review("verified")
        delivery = self.distinct["delivery"]
        delivery["seconds"] += 1
        self.assertEqual(self.record()["outcome"], "fix")
        delivery.pop("receipt")
        delivery.update(status="absent", seconds=99)
        self.assertIn("관찰 29초 · 기한 전 종료", self.review("missing")[1])
        delivery["seconds"] = 100
        self.assertIn("담당자 기한 내 미수신", self.review("fix")[1])
        self.distinct["alarm"].update(status="absent", seconds=100)
        self.assertIn("기한 내 경보 미발생", self.review("fix")[1])

    def test_duplicate_evidence_wrong_recipient_and_impossible_timestamps(self):
        self.fixed()
        for item, field, value in (
            (self.cases["download_distinct"], "id", 111),
            (self.distinct["event"], "id", 111),
            (self.distinct["alarm"], "id", 111),
            (self.distinct["delivery"], "id", 111),
            (self.distinct["delivery"], "recipient", 5),
            (self.distinct["delivery"], "receipt", 91033781),
            (self.distinct["alarm"], "seconds", 69),
            (self.distinct["delivery"], "seconds", 74),
        ):
            old = item[field]
            item[field] = value
            self.assertEqual(self.record()["outcome"], "conflict")
            item[field] = old
        self.distinct["delivery"]["receipt"] = 91033781
        section, _, ledger = self.review("conflict")
        self.assertEqual(set(section["records"][0]["areas"].values()), {"conflict"})
        self.assertFalse(ledger["history"]["items"])

    def test_missing_drill_does_not_erase_the_other_finding(self):
        self.row["drills"].pop("download_repeat")
        section, _, _ = self.review("fix")
        self.assertEqual(
            section["records"][0]["areas"], dict(download_repeat="missing", download_distinct="fix")
        )
        self.fixed()
        self.cases.pop("download_repeat")
        self.review("missing")

    def test_unmatched_scope_or_absent_file_never_passes(self):
        for name in list(self.files):
            original = self.files.pop(name)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[name] = original
        self.row["artifact"] = "older"
        self.assertIsNone(self.review("retest")[0]["evidence"])
        self.row["artifact"] = self.policy["artifact"]
        self.row["run"] = "different"
        self.assertIsNone(self.review("unverified")[0]["evidence"])
        self.row["run"] = PRIVATE
        self.checks["results"].append(deepcopy(self.row))
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_another_run_can_dispute_only_the_matching_drill(self):
        other = deepcopy(self.row)
        other["run"] = "another"
        for drill in other["drills"].values():
            drill["delivery"]["receipt"] += 10
        self.checks["results"].append(other)
        self.fixed()
        section, out, ledger = self.review("conflict")
        self.assertEqual(section["records"][0]["conflicts"], {"download_distinct": [2]})
        self.assertIn("확인 보류", out)
        self.assertEqual(
            [x["topic"] for x in ledger["history"]["items"]], ["downloads.download_repeat"]
        )

    def test_identifying_fields_types_and_invalid_drill_conditions_are_rejected(self):
        case = self.cases["download_distinct"]
        for item, field, value in (
            (case, "max_files", True),
            (case, "request_count", 2),
            (case, "file", 1),
            (case, "window_seconds", 0),
            (self.cases["download_repeat"], "file", PRIVATE),
            (self.cases, PRIVATE, {}),
            (self.requests[0], "seconds", 1.5),
            (self.requests[0], "file", 0),
            (self.requests[0], "result", PRIVATE),
            (self.requests[0], "path", PRIVATE),
            (self.requests[0], "tenant", PRIVATE),
            (self.row, "checks", {}),
            (self.distinct["event"], "requests", {}),
            (self.distinct, "url", PRIVATE),
            (self.distinct["delivery"], "receipt", False),
        ):
            before = item.copy()
            item[field] = value
            self.review("invalid")
            item.clear()
            item.update(before)

    def test_downloads_only_extend_files_and_dispute_an_unused_declaration(self):
        self.files.update(samples("project"))
        self.files.update(samples("volume"))
        _, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(
            [n for n, area in areas.items() for t in area["tasks"] if t["feature"] == "downloads"],
            ["06", "06"],
        )
        self.assertEqual(areas["06"]["status"], "fix")
        self.assertEqual(areas["05"]["status"], "fix")
        self.fixed()
        project = self.files["project-scope.json"]
        project["features"]["files"] = "unused"
        project["exclusions"]["files"] = dict(reason="absent", evidence="unused")
        _, _, ledger = self.review("verified")
        self.assertEqual(ledger["project"]["areas"]["06"]["status"], "conflict")
        self.assertFalse(any(x["topic"].startswith("downloads.") for x in ledger["history"]["items"]))
