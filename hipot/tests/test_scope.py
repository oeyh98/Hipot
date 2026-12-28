"""Exercise release coverage independently of prior findings and of the current directory."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

PLUGIN = Path(__file__).resolve().parents[1]
MARKER = "DO-NOT-ECHO-SYNTHETIC"


def example(name):
    return json.loads((PLUGIN / "examples" / name).read_text(encoding="utf-8"))


class ScopeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.inputs = self.work / "security-reports"
        self.inputs.mkdir()
        self.inventory = example("deployment.json")
        self.coverage = example("coverage.json")
        self.apps = self.inventory["targets"]
        self.records = self.coverage["results"]
        # Preserve a v0.3 file-only fixture, independent of the key review demo.
        for record in self.records:
            record.pop("web", None)
            for item in record["files"]:
                item.pop("refs", None)
        self.records[2].update(build=42, artifact="web-3-42", run="run-203")

    def write(self, filename, value):
        (self.inputs / filename).write_text(json.dumps(value), encoding="utf-8")

    def review(self, *, inventory=True, coverage=True, save=False, error=False):
        if inventory:
            self.write("deployment.json", self.inventory)
        if coverage:
            self.write("coverage.json", self.coverage)
        cmd = [sys.executable, "-I", "-B", str(PLUGIN / "scripts/review.py")]
        if save:
            cmd.extend(["--save-to", str(self.work / "outputs")])
        run = subprocess.run(cmd, cwd=self.work, capture_output=True, text=True, timeout=10)
        self.assertNotIn(MARKER, run.stdout + run.stderr)
        self.assertEqual(run.returncode, 2 if error else 0, run.stderr)
        if error:
            self.assertFalse(run.stdout)
            self.assertNotIn("Traceback", run.stderr)
            self.assertFalse((self.work / "outputs").exists())
            return run.stderr
        self.assertFalse(run.stderr)
        return run.stdout

    def archive(self):
        (folder,) = (self.work / "outputs").iterdir()
        ledger = (folder / "ledger.json").read_text(encoding="utf-8")
        html = (folder / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(MARKER, ledger + html)
        return json.loads(ledger), html

    def test_complete_without_any_findings_and_in_any_order(self):
        self.records.reverse()
        self.records[0]["files"].reverse()
        out = self.review(save=True)
        ledger, html = self.archive()
        scope = ledger["scope"]
        self.assertEqual(scope["state"], "complete")
        self.assertEqual((scope["checked"], scope["total"]), (3, 3))
        self.assertEqual(scope["targets"][0]["evidence"], [3])
        self.assertEqual(ledger["issues"], [])
        for text in (out, html):
            self.assertIn("파일 검사 범위 확인 · 웹 3개 중 3개 확인", text)
            self.assertIn("키 노출 여부와 실제 배포 상태는 미판정", text)
            self.assertNotIn("배포 승인", text)

    def test_missing_app_not_counted_even_with_empty_audit(self):
        self.write("external.json", [])
        self.records.pop()
        out = self.review(save=True)
        ledger, html = self.archive()
        self.assertEqual(ledger["scope"]["state"], "partial")
        for text in (out, html, "\n".join(ledger["scope"]["summary"])):
            self.assertIn("배포 보류 · 웹 3개 중 2개 확인", text)
            self.assertIn("공유 페이지", text)
            self.assertIn("미검사 · 검사 기록 없음", text)

    def test_coverage_alone_cannot_declare_the_scope(self):
        self.assertIn("전체 범위 미확정", self.review(inventory=False, save=True))
        ledger, _ = self.archive()
        self.assertEqual(ledger["scope"]["state"], "unknown")
        self.assertIsNone(ledger["scope"]["total"])
        self.apps.clear()
        self.assertIn("전체 범위 미확정", self.review())

    def test_inventory_alone_is_not_evidence(self):
        self.assertIn("웹 3개 중 0개 확인", self.review(coverage=False))
        self.records.clear()
        self.assertIn("웹 3개 중 0개 확인", self.review())

    def test_each_binding_field_matters(self):
        original = self.records[2]
        for key, value, problem in (
            ("app", "other", "목록에 없는 앱 또는 환경"),
            ("environment", "preview", "목록에 없는 앱 또는 환경"),
            ("build", 41, "제출 빌드 41"),
            ("artifact", "old", "산출물 불일치"),
            ("rule_version", 2, "검사 기준 버전 불일치"),
            ("source", "unknown", "실행 출처 불일치"),
            ("run", "old", "실행 번호 불일치"),
        ):
            with self.subTest(field=key):
                self.records[2] = dict(original, **{key: value})
                output = self.review()
                self.assertIn("웹 3개 중 2개 확인", output)
                self.assertIn(problem, output)
        self.records[2] = original
        self.coverage["project"] = "other"
        output = self.review()
        self.assertIn("프로젝트 불일치", output)
        self.assertIn("웹 3개 중 0개 확인", output)

    def test_missing_source_on_both_sides_is_not_a_match(self):
        del self.apps[0]["source"]
        del self.records[0]["source"]
        del self.records[1]["rule_version"]
        del self.apps[2]["run"]
        out = self.review()
        self.assertIn("웹 3개 중 0개 확인", out)
        self.assertIn("실행 출처 미확인", out)
        self.assertIn("검사 기준 버전 미확인", out)
        self.assertIn("실행 번호 미확인", out)

    def test_equal_counts_do_not_mask_missing_files(self):
        self.records[0]["files"][2]["id"] = "different"
        self.records[1]["files"][1]["id"] = "file-1"
        self.apps[2]["files"].clear()
        self.records[2]["files"].clear()
        out = self.review(save=True)
        self.assertIn("배포 보류 · 웹 3개 중 0개 확인", out)
        self.assertIn("지연 로딩 청크 미검사", out)
        self.assertIn("목록 외 파일", out)
        self.assertIn("HTML 중복 결과", out)
        self.assertIn("JS 미검사", out)
        self.assertIn("배포 파일 목록 미확정", out)
        ledger, _ = self.archive()
        self.assertEqual([x["checked_files"] for x in ledger["scope"]["targets"]], [4, 2, 0])

    def test_failed_and_excluded_are_not_counted(self):
        self.records[0]["files"][-1].update(status="failed", reason="unreadable")
        self.records[2]["files"][-1].update(status="excluded", reason="policy")
        out = self.review()
        self.assertIn("웹 3개 중 1개 확인", out)
        self.assertIn("압축본 검사 실패(읽기 실패)", out)
        self.assertIn("소스맵 검사 제외(정책상 제외)", out)

    def test_duplicate_and_unmatched_records_do_not_disappear(self):
        self.records.append(dict(self.records[2], environment="preview"))
        out = self.review(save=True)
        self.assertIn("배포 보류", out)
        ledger, _ = self.archive()
        self.assertEqual(ledger["scope"]["unmatched"], [4])
        self.assertEqual(ledger["scope"]["state"], "partial")
        self.records.append(dict(self.records[2], build=41))
        self.assertIn("검사 기록 중복 2건", self.review())

    def test_ambiguous_inventory_or_invalid_evidence_stops_before_saving(self):
        self.apps.append(deepcopy(self.apps[0]))
        self.assertIn("중복", self.review(error=True, save=True))
        self.apps.pop()
        self.apps[0]["files"].append(self.apps[0]["files"][0])
        self.assertIn("중복", self.review(error=True, save=True))
        self.apps[0]["files"].pop()
        for bad in (
            {"build": True},
            {"files": [None]},
            {"files": [{"id": "x", "status": MARKER}]},
            {"source": []},
            {"unexpected": MARKER},
            {"files": [{"id": "y", "status": "failed"}]},
        ):
            with self.subTest(bad=bad):
                self.records[-1] = dict(self.records[0], **bad)
                self.review(error=True, save=True)

    def test_mixed_legacy_and_release_inputs_are_redacted_before_rendering(self):
        for row in (self.apps[0], self.records[0]):
            row.update(app=MARKER, artifact=MARKER, source=MARKER, run=MARKER)
            row["files"][0]["id"] = MARKER
        self.inventory["project"] = self.coverage["project"] = MARKER
        self.write(
            "internal.json",
            [
                {
                    "id": MARKER,
                    "title": MARKER,
                    "control": "tenant",
                    "severity": "high",
                    "verdict": "confirmed",
                }
            ],
        )
        self.write(
            "recheck.json",
            {
                "revision": MARKER,
                "results": [
                    {
                        "id": MARKER,
                        "control": "tenant",
                        "evidence": MARKER,
                        "checks": {"isolated": "pass", "authorized": "pass"},
                    }
                ],
            },
        )
        out = self.review(save=True)
        ledger, html = self.archive()
        self.assertTrue(ledger["redacted"])
        self.assertEqual(ledger["scope"]["checked"], 3)
        for text in (out, html, ledger["issues"][0]["status"]):
            self.assertIn("제출 결과 통과 · 독립 확인 대기", text)
            self.assertNotIn("재검증 통과", text)
