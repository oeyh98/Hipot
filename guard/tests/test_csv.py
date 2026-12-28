"""CSV delivery, spreadsheet handling, and parity with saved review evidence."""

from codecs import BOM_UTF8
import csv
from io import StringIO
import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_csv  # noqa: E402


class CsvTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.work = Path(scratch.name)
        self.file = self.work / "조치 목록.csv"

    def cli(self, *args, code=0):
        run = subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "scripts/review.py", *args],
            cwd=self.work,
            text=True,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(run.returncode, code, run.stderr)
        self.assertNotIn("Traceback", run.stderr)
        return run.stdout

    def read(self, path):
        raw = path.read_bytes()
        self.assertTrue(raw.startswith(BOM_UTF8))
        self.assertTrue(raw.endswith(b"\r\n"))
        self.assertNotIn(b"\r\r\n", raw)
        with path.open(encoding="utf-8-sig", newline="") as stream:
            table = csv.DictReader(stream, strict=True)
            self.assertEqual(
                table.fieldnames,
                ["출처", "구분", "대상", "항목", "판정", "위험도", "근거", "다음 조치"],
            )
            rows = list(table)
        self.assertTrue(rows)
        self.assertTrue(all(None not in r and None not in r.values() for r in rows))
        return rows

    def test_quoting_unicode_and_formula_prefixes(self):
        text = ['따옴표 "와", 쉼표', "첫 줄\r\n다음 줄", "한글", "1+2"]
        formulas = ["=1", "  +2", "-3", "@A", "\t1", "\r1", "\n1", "\ufeff\u200b＝1", "　＠A"]
        data = guard_csv.render([text + formulas + [-2, 0, None]])
        rows = list(csv.reader(StringIO(data.removeprefix("\ufeff"), newline=""), strict=True))
        self.assertEqual(rows, [text + ["'" + x for x in formulas] + ["-2", "0", ""]])

    def test_same_report_from_both_save_modes(self):
        self.cli("--demo")
        self.assertFalse(list(self.work.iterdir()))
        self.cli("--demo", "--csv", self.file)
        self.assertEqual(list(self.work.iterdir()), [self.file])
        out = self.cli("--demo", "--save-to", self.work)
        self.assertIn("report.csv", out)
        (folder,) = self.work.glob("review-*")
        table = folder / "report.csv"
        self.assertEqual(table.read_bytes(), self.file.read_bytes())
        for path in (table, self.file):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        ledger = json.loads((folder / "ledger.json").read_text(encoding="utf-8"))
        rows = self.read(table)
        self.assertTrue(all(row["출처"] == "가상 예시" for row in rows))
        self.assertEqual(rows[0]["판정"], ledger["recommendation"])
        issues = [row for row in rows if row["구분"] == "지적"]
        self.assertEqual([r["판정"] for r in issues], [i["status"] for i in ledger["issues"]])
        self.assertEqual(len(issues), 4)
        self.assertIn("외부 감사 1번(지적), Cloudflare 1번(지적)", issues[0]["근거"])
        self.assertTrue(all(r["위험도"] and r["다음 조치"] for r in issues))

    def test_no_raw_text_even_with_legacy_findings_only(self):
        inputs = self.work / "security-reports"
        inputs.mkdir()
        item = dict(
            id="Private-7",
            title='=Private,"원문"',
            severity="medium",
            control="tenant",
            verdict="confirmed",
        )
        check = dict(id=item["id"], control="tenant", evidence="Private-8", checks={})
        for name, data in (
            ("external", [item]),
            ("recheck", dict(revision="Private-9", results=[check])),
        ):
            (inputs / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
        self.cli("--csv", self.file)
        rows = self.read(self.file)
        self.assertNotIn("Private", self.file.read_text(encoding="utf-8"))
        (issue,) = (row for row in rows if row["구분"] == "지적")
        self.assertEqual((issue["출처"], issue["판정"]), ("제출 자료 검토", "증빙 부족"))
        self.assertIn("미제출", issue["근거"])

    def test_history_keeps_all_events_separate(self):
        self.cli("--demo-history", "--csv", self.file)
        changes = [r["판정"] for r in self.read(self.file) if r["구분"] == "변경"]
        self.assertCountEqual(changes, ["재발", "신규 발견", "지속", "확인 필요", "해결"])

    def test_apps_and_areas_remain_filterable(self):
        self.cli("--demo-apps", "--csv", self.file)
        rows = self.read(self.file)
        apps = {r["대상"] for r in rows if r["구분"] == "앱"}
        areas = [r for r in rows if r["구분"] == "검사 영역"]
        self.assertEqual(len(apps), 4)
        self.assertEqual(len(areas), 24)
        self.assertTrue(all(r["대상"] in apps and r["판정"] for r in areas))
        self.assertIn("미검사", {r["판정"] for r in areas})

    def test_key_impact_has_roles_evidence_and_actions(self):
        self.cli("--demo-impact", "--csv", self.file)
        rows = self.read(self.file)
        self.assertIn("권한", {r["항목"] for r in rows if r["구분"] == "키 영향"})
        tasks = [r for r in rows if r["구분"] == "키 조치"]
        self.assertTrue(tasks)
        self.assertTrue(all(r["항목"] and r["다음 조치"] and r["근거"] for r in tasks))

    def test_ci_pending_still_writes_csv(self):
        inputs = self.work / "security-reports"
        inputs.mkdir()
        (inputs / "external.json").write_text("[]", encoding="utf-8")
        self.cli("--ci-accounts", "--csv", self.file, code=3)
        self.assertIn("종료 코드 3", self.file.read_text(encoding="utf-8-sig"))

    def test_invalid_modes_and_overwrite(self):
        self.cli("--demo", "--csv", "wrong.txt", code=2)
        self.cli("--demo", "--csv", self.file, "--html", "demo.html", code=2)
        self.cli("--demo", "--csv", self.file, "--save-to", self.work, code=2)
        self.cli("--lab", "--csv", self.file, code=2)
        self.assertFalse(list(self.work.iterdir()))
        self.file.write_bytes(b"existing")
        self.cli("--demo", "--csv", self.file, code=2)
        self.assertEqual(self.file.read_bytes(), b"existing")
