"""An access policy snapshot and actual post-restore reads are independent evidence."""

from copy import deepcopy
from itertools import product
import sys

from test_features import PRIVATE, ROOT, ReviewCase, samples

sys.path.insert(0, str(ROOT / "scripts"))
from hipot_suspension import assess_suspension  # noqa: E402


class RestorationTests(ReviewCase):
    section = "suspension"

    def setUp(self):
        self.files = samples("restoration")
        self.policy = self.files["suspension-policy.json"]
        self.data = self.files["suspension-checks.json"]
        self.row = self.data["results"][0]
        self.plan = self.policy["restoration"]
        self.proof = self.row["restoration"]
        self.policy["run"] = self.row["run"] = PRIVATE
        self.actual = self.proof["files"]
        self.actual[0]["readers"][1] = 91033781
        self.preview = self.row["links"][1]["copies"]["preview"]
        self.owner = self.row["links"][0]["copies"]["download"]
        self.normal = self.row["links"][2]["copies"]["original"]

    def fixed(self):
        self.actual[0]["readers"] = [43, 41]
        self.preview["shared_restored"] = "denied"
        self.owner["owner_restored"] = "allowed"

    def record(self):
        return assess_suspension(self.policy, self.data, None).records[0]

    def test_reader_replacement_reopened_preview_and_owner_outage_remain_separate(self):
        self.actual.reverse()
        self.row["links"].reverse()
        report, output, ledger = self.review("fix")
        record = report["records"][0]
        for note in (
            "파일 1번 · 미승인 열람자 포함",
            "파일 1번 · 승인 열람자 누락",
            "링크 2번 · 미리보기 복원 후 열람 허용",
            "링크 1번 · 다운로드본 복원 후 정상 열람 차단",
        ):
            self.assertIn(note, output)
        self.assertEqual(record["counts"]["all_links"]["passed"], 2)
        self.assertEqual(
            record["counts"]["restore_policy"], dict(required=3, passed=2, failed=1, unknown=0)
        )
        self.assertEqual(
            record["counts"]["restore_revoked"], dict(required=5, passed=4, failed=1, unknown=0)
        )
        self.assertEqual(record["counts"]["restore_owner"]["passed"], 6)
        self.assertEqual(record["areas"]["restore_owner"], "restore")
        self.assertEqual(record["areas"]["restore_unaffected"], "verified")
        self.assertFalse(record["incomplete"])
        self.assertNotIn("restoration", record)
        self.assertEqual(len(ledger["history"]["items"]), 8)

    def test_approval_snapshot_matches_exact_sets_including_an_explicit_empty_list(self):
        self.fixed()
        for readers, status in (
            ([41, 43], "verified"),
            ([43], "restore"),
            ([], "restore"),
            ([41, 43, 44], "fix"),
            ([41, 44], "fix"),
        ):
            self.actual[0]["readers"] = readers
            self.assertEqual(self.record()["outcome"], status)
        self.actual.pop(0)
        record = self.record()
        self.assertEqual(record["outcome"], "missing")
        self.assertEqual(record["counts"]["restore_policy"]["unknown"], 1)
        self.assertEqual(record["areas"]["restore_owner"], "verified")
        self.proof.pop("files")
        self.assertEqual(self.record()["counts"]["restore_policy"]["unknown"], 3)

    def test_ambiguous_file_scope_withholds_only_policy_counts(self):
        self.fixed()
        for item in (self.actual[0], dict(file=999, readers=[])):
            self.actual.append(item)
            record = self.record()
            self.assertNotIn("restore_policy", record["counts"])
            self.assertEqual(record["areas"]["restore_policy"], "conflict")
            self.assertEqual(record["counts"]["restore_revoked"]["passed"], 5)
            self.actual.pop()

    def test_several_links_on_one_file_count_once_for_settings(self):
        self.fixed()
        for links in (self.policy["case"]["links"], self.row["links"]):
            links[1]["file"] = 71
        for group in (self.plan, self.proof):
            group["files"].pop(1)
        record = self.review("verified")[0]["records"][0]
        self.assertEqual(record["counts"]["restore_policy"]["passed"], 2)
        self.assertEqual(record["counts"]["restore_revoked"]["passed"], 5)

    def test_before_cutoff_and_final_probe_across_all_results(self):
        self.fixed()
        values = ("allowed", "denied", "skip", "error", None)
        for probe, part, prefix, field in (
            (self.preview, "restore_revoked", "", "shared_restored"),
            (self.owner, "restore_owner", "owner_", "owner_restored"),
            (self.normal, "restore_unaffected", "", "shared_restored"),
        ):
            original = dict(probe)
            for before, after, final in product(values, repeat=3):
                for key, value in (
                    (prefix + "before", before),
                    (prefix + "after", after),
                    (field, final),
                ):
                    if value is None:
                        probe.pop(key, None)
                    else:
                        probe[key] = value
                blocked = part == "restore_revoked"
                expected = "missing"
                if final == ("allowed" if blocked else "denied"):
                    expected = "fix" if blocked else "restore"
                elif (
                    final in ("allowed", "denied")
                    and before == "allowed"
                    and (not blocked or after == "denied")
                ):
                    expected = "verified"
                self.assertEqual(self.record()["areas"][part], expected, (part, before, after, final))
            probe.update(original)

    def test_missing_probes_or_cutoff_cannot_hide_a_known_exposure(self):
        self.preview["after"] = "error"
        self.normal.pop("shared_restored")
        self.row["links"][0]["copies"]["original"]["shared_restored"] = "skip"
        record = self.review("fix")[0]["records"][0]
        self.assertTrue(record["incomplete"])
        self.assertEqual(record["areas"]["suspend_copies"], "missing")
        self.assertEqual(record["areas"]["restore_unaffected"], "missing")
        self.assertEqual(
            record["counts"]["restore_revoked"], dict(required=5, passed=3, failed=1, unknown=1)
        )
        self.preview["shared_restored"] = "denied"
        self.assertEqual(self.record()["areas"]["restore_revoked"], "missing")

    def test_missing_approval_or_receipt_does_not_change_original_suspension(self):
        for key, value in (
            ("approval", 92),
            ("receipt", self.row["receipt"]),
            ("restored_at", 25),
            ("recheck_at", 30),
        ):
            old = self.proof[key]
            self.proof[key] = value
            record = self.record()
            self.assertEqual(record["outcome"], "conflict")
            self.assertEqual(record["counts"]["all_links"]["passed"], 2)
            self.assertFalse(any(k.startswith("restore_") for k in record["counts"]))
            self.proof.pop(key)
            self.assertEqual(self.record()["outcome"], "missing")
            self.proof[key] = old
        self.policy.pop("restoration")
        self.assertEqual(self.record()["outcome"], "missing")
        self.row.pop("restoration")
        self.assertEqual(self.record()["outcome"], "missing")
        self.policy["restoration"] = self.plan
        self.preview["after"] = "allowed"
        result = self.review("fix")[0]["records"][0]
        self.assertEqual(result["areas"]["restore_policy"], "missing")
        self.assertEqual(result["areas"]["suspend_copies"], "fix")

    def test_reused_proof_and_wrong_parent_identity_cannot_certify_restoration(self):
        other = deepcopy(self.row)
        other.update(receipt=404, run="different")
        self.data["results"].append(other)
        self.assertEqual(self.record()["outcome"], "conflict")
        self.data["results"].pop()
        for key, value in (("tenant", "B"), ("case_id", 888), ("after_at", 19)):
            old = self.row[key]
            self.row[key] = value
            record = self.record()
            self.assertFalse(record["counts"])
            self.assertEqual(set(record["areas"].values()), {"conflict"})
            self.row.pop(key)
            self.assertEqual(set(self.record()["areas"].values()), {"missing"})
            self.row[key] = old
        self.row["artifact"] = "different"
        self.assertIsNone(self.review("retest")[0]["evidence"])

    def test_disputed_cutoff_withholds_restoration_success_even_without_a_second_restore(self):
        self.fixed()
        other = deepcopy(self.row)
        other.update(receipt=412, run="different")
        other.pop("restoration")
        other["links"][0]["copies"]["original"]["after"] = "allowed"
        self.data["results"].append(other)
        record = self.review("conflict")[0]["records"][0]
        self.assertEqual(record["conflicts"], {"suspend_links": [2], "restore_revoked": [2]})
        self.assertNotIn("restore_revoked", record["counts"])
        self.assertEqual(record["counts"]["restore_policy"]["passed"], 3)

    def test_only_affected_passes_are_disputed_and_not_recorded_as_clean(self):
        other = deepcopy(self.row)
        other.update(receipt=412, run="different")
        other["restoration"]["receipt"] = 413
        self.data["results"].append(other)
        self.fixed()
        report, output, ledger = self.review("conflict")
        record = report["records"][0]
        self.assertEqual(
            set(record["conflicts"]), {"restore_policy", "restore_owner", "restore_revoked"}
        )
        self.assertNotIn("파일 3개 · 일치 3개", output)
        self.assertEqual(len(ledger["history"]["items"]), 5)

    def test_wrong_owner_duplicate_or_unapproved_variant_cannot_pass(self):
        self.fixed()
        self.row["links"][1]["owner"] = 99
        self.assertEqual(self.record()["areas"]["restore_owner"], "conflict")
        self.row["links"][1]["copies"]["download"] = self.owner
        self.assertEqual(self.record()["areas"]["restore_revoked"], "conflict")
        self.row["links"].append(self.row["links"][2])
        record = self.record()
        self.assertNotIn("restore_unaffected", record["counts"])
        self.assertEqual(record["areas"]["restore_policy"], "verified")

    def test_approval_requires_all_files_once_with_owner(self):
        for field, value in (("file", 72), ("file", 899), ("readers", [43]), ("readers", [41, 41])):
            old = self.plan["files"][0][field]
            self.plan["files"][0][field] = value
            with self.assertRaises(ValueError):
                self.record()
            self.plan["files"][0][field] = old
        self.plan["files"].pop()
        self.review("invalid")

    def test_reject_private_fields_non_integer_ids_and_claimed_results(self):
        for item, key, value in (
            (self.plan, "approval", True),
            (self.plan, "readers", PRIVATE),
            (self.proof, "receipt", 0),
            (self.proof, "restored_at", 30.5),
            (self.proof, "verified", True),
            (self.proof, "files", {}),
            (self.actual[0], "url", PRIVATE),
            (self.actual[0], "readers", [PRIVATE]),
            (self.actual[0], "readers", [41, 41]),
            (self.actual[0], "file", True),
            (self.preview, "owner_restored", PRIVATE),
            (self.preview, "shared_restored", False),
        ):
            before = dict(item)
            item[key] = value
            self.review("invalid")
            item.clear()
            item.update(before)

    def test_project_scopes_restoration_to_files_and_exclusion_cannot_close_history(self):
        self.files.update(samples("project"))
        ledger = self.review("fix")[2]
        areas = ledger["project"]["areas"]
        self.assertEqual(
            [
                n
                for n, area in areas.items()
                for task in area["tasks"]
                if task["feature"] == "suspension"
            ],
            ["06"] * 8,
        )
        self.assertEqual(areas["06"]["status"], "fix")
        self.fixed()
        inventory = self.files["project-scope.json"]
        inventory["features"]["files"] = "unused"
        inventory["exclusions"]["files"] = dict(reason="absent", evidence="unused")
        ledger = self.review("verified")[2]
        self.assertEqual(ledger["project"]["areas"]["06"]["status"], "conflict")
        self.assertFalse(any(x["topic"].startswith("suspension.") for x in ledger["history"]["items"]))
