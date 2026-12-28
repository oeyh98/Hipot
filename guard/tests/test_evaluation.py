"""Test both the fixed release criteria and the evaluator's ability to report regressions."""

from codecs import BOM_UTF8
from contextlib import redirect_stdout
from copy import deepcopy
import csv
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
import guard_cases as cases  # noqa: E402
import guard_evaluation as evaluation  # noqa: E402
import review  # noqa: E402


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory(prefix="guard quality ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def cli(self, *args, code=0):
        command = [sys.executable, "-I", "-B", str(ROOT / "scripts/review.py"), "--evaluate", *args]
        result = subprocess.run(command, text=True, capture_output=True, cwd=self.root, timeout=15)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn(cases.MARKER, result.stdout + result.stderr)
        return result.stdout

    def test_reports_grade_all_areas_in_isolation(self):
        # The caller's folder contains invalid data, which evaluation must not consume.
        (self.root / "security-reports").symlink_to(self.root)
        (self.root / "previous-ledger.json").write_text("invalid")
        output = self.root / "new data"
        summary = self.cli("--save-to", output)
        self.assertIn("일치 72/72", summary)
        (saved,) = output.glob("evaluation-*")
        self.assertEqual(
            {p.name for p in saved.iterdir()},
            {"evaluation.json", "evaluation.html", "evaluation.csv"},
        )
        raw = (saved / "evaluation.json").read_text()
        html = (saved / "evaluation.html").read_text()
        encoded = (saved / "evaluation.csv").read_bytes()
        self.assertTrue(encoded.startswith(BOM_UTF8))
        table = encoded.decode("utf-8-sig")
        for token in (cases.MARKER, "demo-1", "company-a", "quote_id"):
            self.assertNotIn(token, raw + html + summary + table)
        data = json.loads(raw)
        self.assertIs(data["synthetic"], True)
        self.assertEqual(
            data["guard_version"], json.loads((ROOT / "plugin.json").read_text())["version"]
        )
        self.assertEqual((data["total"], data["matched"], data["runs"]), (72, 72, 84))
        rows = list(csv.DictReader(StringIO(table)))
        self.assertEqual(len(rows), data["total"])
        self.assertEqual(len({(r["영역 번호"], r["평가 항목"]) for r in rows}), 72)
        self.assertTrue(all(r["Guard 버전"] == data["guard_version"] for r in rows))
        self.assertTrue(all(r["일치 여부"] == "일치" for r in rows))
        self.assertTrue(all(r["기대 판정"] == r["실제 판정"] for r in rows))
        self.assertTrue(all(r["재발 시 기대 판정"] == r["재발 시 실제 판정"] for r in rows))
        self.assertEqual(sum(bool(r["재발 시 실제 판정"]) for r in rows), 12)
        self.assertEqual(
            data["metrics"],
            dict(detected=12, false_positives=0, missing_accepted=0, foreign_accepted=0, marker_leaks=0),
        )
        self.assertEqual([row["number"] for row in data["areas"]], [f"{i:02}" for i in range(1, 13)])
        self.assertEqual(html.count("<details>"), 12)
        self.assertEqual(html.count('class="ok"'), 72)
        self.assertNotIn("<script", html)
        self.assertIn(data["note"], html)
        for row in data["areas"]:
            self.assertIn(row["scenario"], html)
            checks = row["checks"]
            self.assertEqual(set(checks), {"detect", "normal", "missing", "scope", "continue", "retest"})
            self.assertTrue(all(check["matched"] for check in checks.values()))
            for key in ("scope", "missing"):
                facts = checks[key]["steps"][0]["actual"]
                self.assertEqual(
                    (facts["status"], facts["state"], facts["event"]), ("missing", "open", "pending")
                )
            self.assertEqual(checks["continue"]["steps"][0]["actual"]["peer"], "missing")
            self.assertEqual(
                [step["actual"]["event"] for step in checks["retest"]["steps"]], ["resolved", "reopened"]
            )

    def test_one_observation_changes_with_identical_approval(self):
        base = cases.baseline()
        original = deepcopy(base)
        for number, case in cases.CASES.items():
            with self.subTest(number=number):
                normal = cases.sample(base, number, "test")
                bad = cases.sample(base, number, "test", violation=True)
                gap = cases.sample(base, number, "test", missing=number)
                outside = cases.sample(base, number, "test", foreign=True)
                self.assertNotEqual(normal, bad)
                for sample in (normal, bad):
                    row = sample[case.result_file]["results"][0]
                    for key in case.path[:-1]:
                        row = row[key]
                    del row[case.path[-1]]
                    self.assertEqual(sample, gap)
                outside[case.result_file]["results"][0]["app"] = "customer"
                self.assertEqual(outside, cases.sample(base, number, "test"))
        self.assertEqual(base, original)

    def test_real_trial_with_injected_mistakes_returns_one_and_reports_each_error(self):
        original = review.evaluation_trial

        def broken(directory, previous):
            ledger, leak = original(directory, previous)
            area = ledger["project"]["areas"]
            stage = directory.name
            if stage == "01-detect":
                ledger["keys"]["decision"] = "hold"
                area["01"]["status"] = "missing"
            if stage == "02-normal":
                area["02"]["status"] = "fix"
            if stage == "03-missing":
                area["03"]["status"] = "verified"
            if stage == "04-scope":
                area["04"]["status"] = "verified"
            if stage == "05-continue":
                area["01"]["status"] = "verified"
            if stage == "06-reopened":
                for item in ledger["history"]["items"]:
                    if item["topic"] == "sharing.files":
                        item["event"] = "new"
            if stage == "07-fixed":
                leak = True
            return ledger, leak

        args = ["review.py", "--evaluate", "--save-to", str(self.root)]
        with (
            patch.object(sys, "argv", args),
            patch.object(review, "evaluation_trial", broken),
            redirect_stdout(StringIO()) as out,
        ):
            self.assertEqual(review.main(), 1)
        (saved,) = self.root.glob("evaluation-*")
        report = json.loads((saved / "evaluation.json").read_text())
        self.assertEqual(report["matched"], 65)
        self.assertEqual(report["scores"]["retest"], 10)
        self.assertEqual(
            report["metrics"],
            dict(detected=11, false_positives=1, missing_accepted=1, foreign_accepted=1, marker_leaks=1),
        )
        self.assertEqual((saved / "evaluation.html").read_text().count("<details open>"), 7)
        table = (saved / "evaluation.csv").read_text(encoding="utf-8-sig")
        self.assertNotIn(cases.MARKER, table)
        failures = {
            r["영역 번호"]: r for r in csv.DictReader(StringIO(table)) if r["일치 여부"] == "불일치"
        }
        self.assertEqual(len(failures), 7)
        self.assertIn("웹 보류", failures["01"]["실제 판정"])
        self.assertIn("재발", failures["06"]["재발 시 기대 판정"])
        self.assertNotIn("재발", failures["06"]["재발 시 실제 판정"])
        self.assertIn("비공개 표식 출력", failures["07"]["실제 판정"])
        self.assertIn("불일치 7", out.getvalue())
        self.assertIn("비공개 표식 출력", out.getvalue())
        for text in ("기대  ", "실제  "):
            self.assertEqual(out.getvalue().count(text), 7)

    def test_detects_marker_on_each_output_without_printing_it(self):
        for name, value in cases.sample(cases.baseline(), "01", "test").items():
            (self.root / name).write_text(json.dumps(value))
        for module, function, fake in (
            (review, "console", lambda *args: print(cases.MARKER)),
            (review, "html_report", lambda *args: cases.MARKER),
            (review, "ledger_data", lambda *args: {"test": cases.MARKER}),
            (review.guard_csv, "review_rows", lambda *args: [(cases.MARKER,)]),
        ):
            with (
                self.subTest(function=function),
                patch.object(module, function, fake),
                redirect_stdout(StringIO()) as output,
            ):
                self.assertTrue(review.evaluation_trial(self.root, None)[1])
                self.assertEqual(output.getvalue(), "")

    def test_separate_mode_and_exclusive_save(self):
        for other in (
            (".",),
            ("--previous", "old.json"),
            ("--demo",),
            ("--ci-accounts",),
            ("--apps",),
            ("--lab",),
        ):
            with self.subTest(other=other):
                self.cli(*other, code=2)
        self.assertEqual(list(self.root.iterdir()), [])
        path = self.root / "only.html"
        self.cli("--html", path)
        original = path.read_bytes()
        self.cli("--html", path, code=2)
        self.assertEqual(original, path.read_bytes())
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_incomplete_sample_never_returns_partial_scores(self):
        with patch.object(cases, "EXAMPLES", self.root), self.assertRaisesRegex(ValueError, "미완료"):
            evaluation.evaluate(review.evaluation_trial)
        with patch.dict(cases.CASES, {}, clear=True), self.assertRaisesRegex(ValueError, "평가 영역"):
            evaluation.evaluate(review.evaluation_trial)
