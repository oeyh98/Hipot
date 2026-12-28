"""Bulk sharing suspension must protect every target without breaking normal reads."""

from copy import deepcopy
from itertools import product
import sys

from test_features import PRIVATE, ROOT, ReviewCase, samples

sys.path.insert(0, str(ROOT / "scripts"))
from hipot_suspension import assess_suspension  # noqa: E402


class SuspensionTests(ReviewCase):
    section = "suspension"

    def setUp(self):
        self.files = samples("suspension")
        self.policy = self.files["suspension-policy.json"]
        self.checks = self.files["suspension-checks.json"]
        self.row = self.checks["results"][0]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.links = self.policy["case"]["links"]
        self.items = self.row["links"]
        self.links[0]["file"] = self.items[0]["file"] = self.row["receipt"] = 91033781
        self.preview = self.items[1]["copies"]["preview"]
        self.control = self.items[2]["copies"]["original"]

    def record(self):
        return assess_suspension(self.policy, self.checks, None).records[0]

    def fixed(self):
        self.preview["after"] = "denied"
        self.control["after"] = "allowed"

    def test_suspension_counts_links_once_and_separates_failures(self):
        self.items.reverse()
        section, out, ledger = self.review("fix")
        record = section["records"][0]
        self.assertEqual(
            record["areas"],
            dict(
                suspend_links="verified",
                suspend_copies="fix",
                suspend_unaffected="restore",
                suspend_owner="verified",
            ),
        )
        self.assertEqual(record["counts"]["all_links"], dict(required=2, passed=1, failed=1, unknown=0))
        self.assertEqual(
            record["counts"]["suspend_copies"], dict(required=3, passed=2, failed=1, unknown=0)
        )
        self.assertIn("링크 2번 · 미리보기 중지 후 열람 허용", out)
        self.assertIn("링크 3번 · 원본 정상 열람 차단", out)
        self.assertIsNone(ledger["sharing"])
        self.assertNotIn("downloads", ledger)
        self.assertNotIn("links", record)
        self.assertNotIn("receipt", record)
        self.items[1]["copies"]["original"]["after"] = "allowed"
        self.assertEqual(self.record()["counts"]["all_links"]["failed"], 1)

    def test_every_approved_copy_must_be_checked_and_owner_reads_are_separate(self):
        self.fixed()
        self.items.reverse()
        for link in self.items:
            for name, probe in link["copies"].items():
                owner = probe.pop("owner_after")
                record = self.record()
                self.assertEqual(record["areas"]["suspend_owner"], "missing")
                self.assertEqual(record["counts"]["all_links"]["passed"], 2)
                probe["owner_after"] = "denied"
                self.assertEqual(self.record()["outcome"], "restore")
                probe["owner_after"] = owner
                if link["id"] != 53:
                    after = probe.pop("after")
                    record = self.record()
                    self.assertEqual(record["outcome"], "missing", name)
                    self.assertEqual(record["counts"]["all_links"]["unknown"], 1)
                    probe["after"] = after
        self.review("verified")

    def test_before_and_after_combinations_for_target_control_and_owner(self):
        self.fixed()
        values = ("allowed", "denied", "skip", "error", None)
        for probe, prefix, area in (
            (self.preview, "", "suspend_copies"),
            (self.preview, "owner_", "suspend_owner"),
            (self.control, "", "suspend_unaffected"),
        ):
            original = probe.copy()
            for before, after in product(values, repeat=2):
                for key, value in (("before", before), ("after", after)):
                    if value is None:
                        probe.pop(prefix + key, None)
                    else:
                        probe[prefix + key] = value
                expected = "missing"
                if area == "suspend_copies" and after == "allowed":
                    expected = "fix"
                elif before == "allowed" and after in ("allowed", "denied"):
                    expected = (
                        "restore" if after == "denied" and area != "suspend_copies" else "verified"
                    )
                self.assertEqual(self.record()["areas"][area], expected, (area, before, after))
            probe.update(original)

    def test_missing_observations_do_not_erase_known_exposure(self):
        self.items.pop(0)
        record = self.review("fix")[0]["records"][0]
        self.assertEqual(record["counts"]["all_links"], dict(required=2, passed=0, failed=1, unknown=1))
        self.assertEqual(record["areas"]["suspend_links"], "missing")
        self.assertTrue(record["incomplete"])
        self.items.pop()
        self.assertEqual(self.record()["areas"]["suspend_unaffected"], "missing")
        self.items.clear()
        self.assertEqual(set(self.record()["areas"].values()), {"missing"})

    def test_unmatched_file_or_ambiguous_link_set_cannot_certify_suspension(self):
        self.fixed()
        for extra in (self.items[0], dict(self.items[0], id=999), {}):
            self.items.append(extra)
            record = self.record()
            self.assertEqual(record["outcome"], "conflict")
            self.assertFalse(record["counts"])
            self.items.pop()
        self.items[0]["copies"]["preview"] = self.preview
        record = self.record()
        self.assertEqual(record["areas"]["suspend_copies"], "conflict")
        self.assertNotIn("all_links", record["counts"])
        self.items[0]["copies"].pop("preview")
        self.items[0]["file"] = 72
        self.assertEqual(self.review("conflict")[0]["records"][0]["areas"]["suspend_links"], "conflict")

    def test_wrong_owner_or_missing_owner_does_not_mask_a_shared_file(self):
        self.items[1]["owner"] = 44
        record = self.record()
        self.assertEqual(record["areas"]["suspend_owner"], "conflict")
        self.assertEqual(record["counts"]["all_links"]["failed"], 1)
        self.items[1].pop("owner")
        self.assertEqual(self.record()["areas"]["suspend_owner"], "missing")

    def test_ambiguous_timing_case_or_reused_receipt_rejects_the_entire_row(self):
        for key, value in (
            ("before_at", 20),
            ("stopped_at", 26),
            ("after_at", 19),
            ("case_id", 3),
            ("tenant", "B"),
        ):
            original = self.row[key]
            self.row[key] = value
            record = self.record()
            self.assertEqual(set(record["areas"].values()), {"conflict"})
            self.assertFalse(record["counts"])
            self.row.pop(key)
            self.assertEqual(self.record()["outcome"], "missing")
            self.row[key] = original
        self.checks["results"].append(dict(self.row, run="older"))
        self.assertFalse(self.review("conflict")[2]["history"]["items"])

    def test_other_run_can_dispute_only_matching_passes_and_withholds_rollup(self):
        other = deepcopy(self.row)
        other.update(run="different", receipt=403)
        self.checks["results"].append(other)
        self.fixed()
        section, out, ledger = self.review("conflict")
        selected = section["records"][0]
        self.assertEqual(selected["conflicts"], {"suspend_copies": [2], "suspend_unaffected": [2]})
        self.assertNotIn("all_links", selected["counts"])
        self.assertNotIn("전체 차단 2개", out)
        self.assertEqual(len(ledger["history"]["items"]), 2)

    def test_wrong_build_unapproved_run_missing_file_or_duplicate_can_never_pass(self):
        self.fixed()
        for name in list(self.files):
            original = self.files.pop(name)
            self.assertIsNone(self.review("missing")[0]["evidence"])
            self.files[name] = original
        for key, value, status in (("artifact", "other", "retest"), ("run", "other", "unverified")):
            original = self.row[key]
            self.row[key] = value
            self.assertIsNone(self.review(status)[0]["evidence"])
            self.row[key] = original
        self.checks["results"].append(dict(self.row, receipt=403))
        self.assertIsNone(self.review("conflict")[0]["evidence"])

    def test_policy_requires_two_targets_real_derivatives_and_an_independent_control(self):
        for item, key, value in (
            (self.links[0], "variants", ["preview"]),
            (self.links[0], "variants", ["original", "original"]),
            (self.links[2], "file", 72),
            (self.links[0], "id", 52),
            (self.links[2], "action", "stop"),
            (self.links[0], "action", "keep"),
        ):
            original = item[key]
            item[key] = value
            with self.assertRaises(ValueError):
                self.record()
            item[key] = original
        for link in self.links[:2]:
            link["variants"] = ["original"]
        self.review("invalid")

    def test_private_values_claimed_totals_and_wrong_types_are_rejected(self):
        for item, key, value in (
            (self.links[1], "id", True),
            (self.links[1], "file", PRIVATE),
            (self.links[1], "variants", ["original", PRIVATE]),
            (self.items[0], "owner", 0),
            (self.items[0], "url", PRIVATE),
            (self.items[0]["copies"], PRIVATE, {}),
            (self.row, "stopped_at", 20.5),
            (self.row, "checks", {}),
            (self.row, "stopped_count", 2),
            (self.preview, "after", PRIVATE),
        ):
            before = item.copy()
            item[key] = value
            self.review("invalid")
            item.clear()
            item.update(before)

    def test_suspension_extends_only_area_six_and_unused_cannot_close_a_finding(self):
        self.files.update(samples("project"))
        _, _, ledger = self.review("fix")
        areas = ledger["project"]["areas"]
        self.assertEqual(
            [n for n, a in areas.items() for t in a["tasks"] if t["feature"] == "suspension"],
            ["06"] * 4,
        )
        self.assertEqual(areas["06"]["status"], "fix")
        self.fixed()
        inventory = self.files["project-scope.json"]
        inventory["features"]["files"] = "unused"
        inventory["exclusions"]["files"] = dict(reason="absent", evidence="unused")
        _, _, ledger = self.review("verified")
        self.assertEqual(ledger["project"]["areas"]["06"]["status"], "conflict")
        self.assertFalse(any(x["topic"].startswith("suspension.") for x in ledger["history"]["items"]))
