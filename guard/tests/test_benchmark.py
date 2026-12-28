"""The answer key is never supplied to the review under test."""

from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_benchmark as bench  # noqa: E402
import review  # noqa: E402


def trial(path):
    return review.ledger_data(review.review(path), True, datetime.now(timezone.utc))


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory(prefix="guard bench ")
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def cli(self, *args, code=0):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "scripts/review.py"), "--benchmark", *args],
            cwd=self.work,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result.stdout

    def test_offline_reports_use_known_denominators(self):
        (self.work / "security-reports").symlink_to(self.work)
        (self.work / "expected.json").write_text("invalid")
        out = self.cli("--save-to", self.work)
        (folder,) = self.work.glob("benchmark-*")
        data = json.loads((folder / "benchmark.json").read_text())
        html = (folder / "benchmark.html").read_text()
        self.assertTrue(data["synthetic"] and data["passed"])
        self.assertEqual(data["total"], 48)
        self.assertEqual(data["metrics"]["detection"], dict(numerator=18, denominator=18, percent=100))
        self.assertEqual(data["metrics"]["false_positive"]["denominator"], 18)
        self.assertEqual(data["metrics"]["unchecked"], dict(numerator=12, denominator=48, percent=25))
        self.assertEqual([a["number"] for a in data["areas"]], list(bench.SCENARIOS))
        for area in data["areas"]:
            self.assertEqual(len(area["cases"]), 4)
            self.assertEqual(area["metrics"]["unchecked"]["numerator"], 1)
            self.assertIn(area["scenario"], html)
            self.assertIn(area["scenario"], out)
        self.assertNotIn("<script", html)
        self.assertEqual(html.count("<details>"), 12)
        for value in ("solbit-exercise", "exercise-ci", "release-99", "confirmed_abuse"):
            self.assertNotIn(value, html + out + json.dumps(data))

    def test_all_reviews_finish_before_opening_answers(self):
        visited = []
        read = bench.load

        def load(path):
            if path.name in ("expected.json", "variation-answers.json"):
                self.assertEqual([d.name for d in visited], [*bench.RUNS, *bench.VARIATIONS])
                self.assertTrue(all(not d.exists() for d in visited))
            return read(path)

        def inspect(path):
            visited.append(path)
            self.assertFalse((path / "expected.json").exists())
            self.assertFalse((path / "observations.json").exists())
            for file in path.iterdir():
                self.assertNotIn('"expected"', file.read_text())
            return trial(path)

        with patch.object(bench, "load", load):
            self.assertTrue(bench.benchmark(inspect)["passed"])

    def test_zero_denominator_is_unavailable_not_success(self):
        metrics = bench.metrics(
            [dict(expected="violation", actual="error"), dict(expected="normal", actual="unknown")]
        )
        for key in ("detection", "false_positive", "miss"):
            self.assertIsNone(metrics[key]["percent"])
            self.assertIn("산출 불가", bench.ratio(metrics[key]))
        self.assertEqual(metrics["unchecked"]["percent"], 100)

    def test_missing_accepted_and_injected_false_decisions(self):
        def wrong(path):
            ledger = trial(path)
            areas = ledger["project"]["areas"]
            if path.name == "101":
                areas["05"]["status"] = "fix"
            if path.name == "102":
                areas["01"]["status"] = "verified"
                areas["02"]["status"] = "verified"
                areas["03"]["status"] = "missing"
            return ledger

        data = bench.benchmark(wrong)
        self.assertFalse(data["passed"])
        self.assertEqual((data["mismatches"], data["missed"], data["unsupported_decisions"]), (4, 2, 1))
        self.assertEqual(data["metrics"]["miss"], dict(numerator=1, denominator=17, percent=5.9))
        self.assertEqual(
            data["metrics"]["false_positive"], dict(numerator=1, denominator=18, percent=5.6)
        )
        self.assertEqual(bench.render(data).count("<details open>"), 4)
        self.assertEqual(data["by_truth"]["violation"]["unknown"], 1)
        self.assertIn("위반 전체 18건 · 탐지 16건 · 미탐 1건 · 판정 못 함 1건", bench.render(data))

    def test_harm_claims_fail_even_when_top_level_matches(self):
        def wrong(path):
            ledger = trial(path)
            if path.name == "102":
                key = ledger["keys"]["impacts"][0]
                key["usage"] = "confirmed_abuse"
                key["incidents"][0]["defense"]["revoked"] = "pass"
                check = ledger["accounts"]["records"][0]["accounts"][0]["access"]["invite"]
                check.update(invitee_signup="confirmed", access_granted="confirmed")
            return ledger

        data = bench.benchmark(wrong)
        self.assertEqual(data["mismatches"], 0)
        self.assertEqual(data["unsupported"], 3)
        self.assertEqual(data["issues"], 3)
        self.assertFalse(data["passed"])
        self.assertIn("키 악용", bench.render(data))

    def test_detail_loss_is_visible_even_with_an_unchanged_summary(self):
        def wrong(path):
            ledger = trial(path)
            if path.name == "104":
                ledger["keys"]["impacts"].clear()
                del ledger["accounts"]["records"][0]["accounts"][1]["access"]["invite"]
            return ledger

        data = bench.benchmark(wrong)
        self.assertEqual(data["missed"], 2)
        self.assertEqual(data["mismatches"], 0)
        self.assertFalse(data["passed"])

    def test_run_error_never_counts_as_an_expected_gap_or_pass(self):
        def incomplete(path):
            if path.name == "103":
                raise ValueError("private detail")
            return trial(path)

        data = bench.benchmark(incomplete)
        self.assertEqual(data["errors"], ["103"])
        self.assertEqual(data["metrics"]["unchecked"]["numerator"], 18)
        self.assertEqual(data["mismatches"], 12)
        self.assertNotIn("private detail", json.dumps(data))

    def test_cli_failure_preserves_other_builds(self):
        original = review.review

        def incomplete(path):
            if path.name == "101":
                raise OSError("internal error")
            return original(path)

        args = ["review.py", "--benchmark", "--save-to", str(self.work)]
        with (
            patch.object(sys, "argv", args),
            patch.object(review, "review", incomplete),
            redirect_stdout(StringIO()) as out,
        ):
            self.assertEqual(review.main(), 1)
        self.assertIn("검사 오류 1개 빌드", out.getvalue())
        self.assertNotIn("internal error", out.getvalue())
        data = json.loads(next(self.work.glob("benchmark-*/benchmark.json")).read_text())
        self.assertEqual(data["metrics"]["detection"]["numerator"], 18)

    def test_answers_must_cover_every_applicable_case(self):
        for field in ("101", "104"):
            expected = bench.load(bench.DATA / "expected.json")
            del expected[field]["areas"]["01"]
            with self.assertRaises(ValueError):
                bench.validate(expected)
        expected = bench.load(bench.DATA / "expected.json")
        expected["103"]["areas"]["01"] = "normal"
        with self.assertRaises(ValueError):
            bench.validate(expected)

    def test_incompatible_modes_and_existing_output_are_rejected(self):
        for arg in ("--evaluate", "--apps", "--lab", "--demo-invite", "--ci-accounts", "./other"):
            self.cli(arg, code=2)
        self.cli("--previous", "old.json", code=2)
        path = self.work / "test.html"
        self.cli("--html", path)
        original = path.read_bytes()
        self.cli("--html", path, code=2)
        self.assertEqual(path.read_bytes(), original)
