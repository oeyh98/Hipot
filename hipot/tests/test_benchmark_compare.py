"""Offline contrast cases, dropped decisions and compatible historical benchmark reports."""

from copy import deepcopy
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path
import json
import os
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_benchmark import ROOT, bench, trial
from hipot_benchmark_compare import compare, compare_file


class ContrastTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.normal = bench.benchmark(trial)

    def test_guard_version_is_read_only_when_unambiguous(self):
        prior = deepcopy(self.normal)
        prior["guard_version"] = "0.45.0"
        with self.assertRaises(ValueError):
            compare(self.normal, prior)
        prior.pop("hipot_version")
        result = compare(self.normal, prior)
        self.assertEqual(result["previous_version"], "0.45.0")
        self.assertEqual(result["counts"]["still_correct"], 336)

    def test_each_contrast_changes_exactly_one_document_of_the_same_build(self):
        base = bench.load(bench.DATA / "observations.json")["101"]
        original = bench.reports(101, base)
        variants = bench.load(bench.DATA / "variations.json")
        cases = dict(bench.variation_inputs(base, variants))
        self.assertEqual(list(cases), list(bench.VARIATIONS))
        for case, files in cases.items():
            self.assertEqual(files["deployment.json"], original["deployment.json"])
            self.assertEqual(sum(files[f] != original[f] for f in files), 1, case)
        self.assertEqual(len({json.dumps(doc, sort_keys=True) for doc in cases.values()}), 24)
        extra = self.normal["variations"]
        self.assertEqual(len(extra["cases"]), 288)
        self.assertEqual(extra["by_truth"]["normal"]["normal"], 264)
        self.assertEqual(extra["by_truth"]["violation"]["violation"], 12)
        self.assertEqual(extra["by_truth"]["unknown"]["unknown"], 12)
        self.assertEqual(self.normal["total"], 48)
        html = bench.render(self.normal)
        self.assertEqual(html.count("다른 영역 변경 시 정상 유지 22/22건"), 12)
        self.assertIn("사례 224 · 기대 근거 부족", html)

    def test_invalid_data_cannot_silently_change_the_denominator(self):
        base = bench.load(bench.DATA / "observations.json")["101"]
        for bad in ({}, {"api": []}, {"other": 1}, {"limit": 19, "seconds": 61}):
            variations = bench.load(bench.DATA / "variations.json")
            variations["201"] = bad
            with self.assertRaises(ValueError):
                list(bench.variation_inputs(base, variations))
        answers = bench.load(bench.DATA / "variation-answers.json")
        answers["201"] = answers["202"]
        with self.assertRaises(ValueError):
            bench.grade_variations({}, answers)

    def test_unresolved_violation_does_not_hide_behind_perfect_rate(self):
        def wrong(path):
            ledger = trial(path)
            if path.name == "102":
                ledger["project"]["areas"]["05"]["status"] = "missing"
            return ledger

        result = bench.benchmark(wrong)
        self.assertEqual(result["metrics"]["detection"]["percent"], 100)
        self.assertEqual(result["metrics"]["detection"]["denominator"], 17)
        self.assertIn(
            "위반 전체 18건 · 탐지 17건 · 미탐 0건 · 판정 못 함 1건", bench.render(result)
        )
        self.assertFalse(result["passed"])

    def test_miss_and_false_alarm_on_unrelated_area_fail_independently(self):
        def wrong(path):
            ledger = trial(path)
            if path.name == "201":
                ledger["project"]["areas"]["01"]["status"] = "verified"
                ledger["project"]["areas"]["05"]["status"] = "fix"
            if path.name == "202":
                ledger["project"]["areas"]["01"]["status"] = "fix"
            return ledger

        data = bench.benchmark(wrong)
        self.assertEqual(data["mismatches"], 0)
        self.assertFalse(data["passed"])
        extra = data["variations"]
        self.assertEqual((extra["focus_mismatches"], extra["control_mismatches"]), (2, 1))
        self.assertEqual(extra["by_truth"]["normal"]["violation"], 1)
        self.assertEqual(extra["by_truth"]["violation"]["normal"], 1)
        self.assertEqual(extra["by_truth"]["unknown"]["violation"], 1)
        with redirect_stdout(StringIO()) as out:
            bench.console(data)
        for text in (out.getvalue(), bench.render(data)):
            self.assertIn("사례 201 · 01번 변경 · 05번 영역", text)
            self.assertIn("평가 결과 확인 필요", text)

    def test_one_failed_trial_does_not_drop_other_cases_or_count_as_unknown(self):
        def broken(path):
            if path.name == "202":
                raise OSError("private-error")
            return trial(path)

        data = bench.benchmark(broken)
        extra = data["variations"]
        self.assertEqual(extra["errors"], ["202"])
        self.assertEqual(extra["by_truth"]["unknown"]["error"], 1)
        self.assertEqual(extra["by_truth"]["normal"]["error"], 11)
        self.assertFalse(data["passed"])
        self.assertNotIn("private-error", json.dumps(data))

    def test_same_total_does_not_cancel_new_regression_and_fix(self):
        old = deepcopy(self.normal)
        new = deepcopy(self.normal)
        old["areas"][0]["cases"][0]["actual"] = "violation"
        new["areas"][1]["cases"][0]["actual"] = "violation"
        old["variations"]["cases"][0]["actual"] = "normal"
        new["variations"]["cases"][0]["actual"] = "error"
        old["areas"].reverse()
        old["variations"]["cases"].reverse()
        old["metrics"] = {"malformed": True}
        old["comparison"] = {"private": "internal"}
        delta = compare(new, old)
        self.assertEqual(delta["compared"], 336)
        self.assertEqual(
            delta["counts"], dict(regressed=1, fixed=1, changed=1, still_correct=333, still_wrong=0)
        )
        self.assertEqual(len(delta["changes"]), 3)
        self.assertNotIn("internal", json.dumps(delta))

    def test_old_text_never_surfaces_even_when_detail_counts_cancel(self):
        old, new = deepcopy(self.normal), deepcopy(self.normal)
        old["combinations"][0]["missed"] = ["<script>private</script>"]
        old["combinations"][0]["codes"]["missed"] = ["server"]
        new["combinations"][0]["missed"] = ["회원 초대"]
        new["combinations"][0]["codes"]["missed"] = ["member"]
        delta = compare(new, old)
        self.assertEqual(delta["counts"]["still_correct"], 336)
        self.assertEqual(delta["details"], [dict(build="101", group="missed", added=1, removed=1)])
        self.assertNotIn("private", json.dumps(delta))
        new["comparison"] = delta
        html = bench.render(new)
        self.assertNotIn("private", html)
        self.assertIn("위반 누락 · 추가 1건 · 사라짐 1건", html)
        old["combinations"][0]["codes"]["missed"] = ["member"]
        self.assertFalse(compare(new, old)["details"])

    def test_errors_never_resolve_old_composite_findings(self):
        old = deepcopy(self.normal)
        old["combinations"][0]["missed"] = ["회원 초대"]
        old["combinations"][0]["codes"]["missed"] = ["member"]

        def incomplete(path):
            if path.name == "101":
                raise ValueError("private")
            return trial(path)

        failed = bench.benchmark(incomplete)
        for left, right in ((failed, old), (old, failed)):
            changes = compare(left, right)
            self.assertFalse(changes["details"])
            self.assertEqual(changes["detail_unavailable"], ["101"])
            self.assertIn("비교 보류", " ".join(bench.comparison_lines(changes)))

    def test_legacy_comparison_discloses_narrower_scope(self):
        old = deepcopy(self.normal)
        old.update(suite_version=1, hipot_version="0.43.0")
        for key in ("variations", "suite_id", "by_truth"):
            del old[key]
        old["areas"][0]["cases"][1]["actual"] = "normal"
        delta = compare(self.normal, old)
        self.assertTrue(delta["legacy"])
        self.assertEqual(delta["compared"], 48)
        self.assertEqual(delta["counts"]["fixed"], 1)
        self.assertIn("비교에서 제외", " ".join(bench.comparison_lines(delta)))
        old["combinations"][0]["issues"] = ["unknown private explanation"]
        self.assertEqual(compare(self.normal, old)["detail_unavailable"], ["101"])

    def test_reject_nonmatching_duplicate_and_missing_rows(self):
        mutations = (
            lambda x: x.update(synthetic=1),
            lambda x: x.update(suite_version=True),
            lambda x: x.update(suite_version=1),
            lambda x: x.update(suite_id="different"),
            lambda x: x.update(hipot_version="<script>"),
            lambda x: x["areas"].pop(),
            lambda x: x["areas"][0]["cases"][0].update(build="102"),
            lambda x: x["areas"][0]["cases"][0].update(expected="violation"),
            lambda x: x["variations"]["cases"][0].update(focus="02"),
            lambda x: x["variations"]["cases"][0].update(actual="anything"),
            lambda x: x["variations"]["cases"].pop(),
            lambda x: x["combinations"][0].update(build="102"),
        )
        for index, mutate in enumerate(mutations):
            old = deepcopy(self.normal)
            mutate(old)
            with self.subTest(index=index), self.assertRaises(ValueError):
                compare(self.normal, old)

    def test_no_follow_and_no_overwrite_on_failed_comparison(self):
        with TemporaryDirectory(prefix="솔빛 비교 ") as tmp:
            folder = Path(tmp)
            old = folder / "previous.json"
            old.write_text(json.dumps(self.normal))
            self.assertEqual(compare_file(self.normal, old)["compared"], 336)
            linked = folder / "linked.json"
            linked.symlink_to(old)
            pipe = folder / "pipe.json"
            os.mkfifo(pipe)
            os.link(old, folder / "copy.json")
            for path in (old, linked, pipe):
                with self.assertRaises(ValueError):
                    compare_file(self.normal, path)
            bad = folder / "bad.json"
            bad.write_text('{"private":"do-not-print"}')
            output = folder / "output"
            for mode in ([], ["--benchmark"], ["--evaluate"]):
                p = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        ROOT / "scripts/review.py",
                        *mode,
                        "--benchmark-baseline",
                        bad,
                        "--save-to",
                        output,
                    ],
                    text=True,
                    capture_output=True,
                    cwd=folder,
                    timeout=15,
                )
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("do-not-print", p.stdout + p.stderr)
                self.assertFalse(output.exists())
