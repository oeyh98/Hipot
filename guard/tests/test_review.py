"""End-to-end checks using isolated synthetic report directories."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


PLUGIN = Path(__file__).resolve().parents[1]
BASE = {
    "id": "DOC-7",
    "title": "문서 열람",
    "severity": "medium",
    "control": "tenant",
    "verdict": "confirmed",
}
CF = {
    "fingerprint": "DOC-7",
    "title": "목록 조회",
    "verdict": "confirmed",
    "severity": {"overall_severity": "high"},
}


class ReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = self.root / "security-reports"
        self.inputs.mkdir()

    def write(self, name, data):
        (self.inputs / name).write_text(json.dumps(data), encoding="utf-8")

    def checks(self, checks, **changes):
        row = {"id": "DOC-7", "control": "tenant", "evidence": "CI-7", "checks": checks}
        row.update(changes)
        self.write("recheck.json", {"revision": "build-12", "results": [row]})

    def run_cli(self, *args, error=False):
        cmd = [sys.executable, "-I", "-B", str(PLUGIN / "scripts/review.py"), *args]
        result = subprocess.run(cmd, cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2 if error else 0, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        if error:
            self.assertFalse(result.stdout)
            return result.stderr
        return result.stdout

    def test_lab_checks_privacy_and_availability(self):
        output = self.run_cli("--lab")
        self.assertIn("수정 전 — 재검증 실패", output)
        self.assertIn("전체 차단 — 재검증 실패", output)
        self.assertIn("소속별 조회 — 재검증 통과", output)
        self.assertIn("판정 가능 20/20건", output)
        self.assertIn("A사 회원 · 팀 초대 생성 · 보호 조치를 수정하세요.", output)
        self.assertIn("B사 관리자 · 계정 회수 후 조회 · 보호 조치를 수정하세요.", output)
        self.assertEqual(list(self.inputs.iterdir()), [])

    def test_demo_is_separate_and_ordered(self):
        self.write("external.json", {"invalid": True})
        out = self.run_cli("--demo")
        self.assertIn("가상 예시", out)
        self.assertIn("검토 4건 · 기각 제외 1건", out)
        self.assertIn("1. [높음 · 재검증 실패]", out)
        self.assertIn("4. [긴급 · 제출 결과 통과 · 독립 확인 대기]", out)
        self.assertIn("배포 보류 · 웹 3개 중 2개 확인", out)
        self.assertIn("공유 페이지", out)
        self.assertIn("제출 빌드 41", out)
        self.run_cli("--demo", str(self.inputs), error=True)

    def test_missing_is_distinct_from_empty(self):
        self.assertIn("파일이 없습니다", self.run_cli(error=True))
        self.write("findings.json", [])
        out = self.run_cli()
        self.assertIn("외부 감사 미제출", out)
        self.assertIn("Cloudflare 0건", out)
        self.assertIn("판정할 항목이 없습니다", out)
        self.assertIn("전체 범위 미확정", out)
        self.assertNotIn("통과", out)

    def test_merge_exact_id_and_keep_highest_severity(self):
        self.write("external.json", [BASE])
        self.write("findings.json", [CF, dict(CF, fingerprint="different")])
        out = self.run_cli()
        self.assertIn("검토 2건", out)
        self.assertIn("[높음 · 조치 필요] 고객사별 자료 분리", out)
        self.assertIn("외부 감사 1번(지적), Cloudflare 1번(지적)", out)
        self.assertEqual(list(self.root.iterdir()), [self.inputs])

    def test_contradiction_has_priority_over_pass(self):
        self.write("external.json", [BASE])
        self.write("findings.json", [dict(CF, verdict="rejected")])
        self.checks({"authorized": "pass", "isolated": "pass"})
        out = self.run_cli()
        self.assertIn("판정 상충", out)
        self.assertNotIn("재검증 통과", out)

    def test_pending_is_not_confirmed(self):
        self.write(
            "findings.json", [{"fingerprint": "P1", "title": "보류", "verdict": "needs_validation"}]
        )
        self.assertIn("미정 · 사실 확인", self.run_cli())

    def test_legacy_checks_never_claim_independent_confirmation(self):
        self.write("internal.json", [BASE])
        for value, expected in [
            (None, "증빙 부족"),
            ("skip", "증빙 부족"),
            ("fail", "재검증 실패"),
            ("pass", "제출 결과 통과 · 독립 확인 대기"),
        ]:
            with self.subTest(authorized=value):
                checks = {"isolated": "pass"}
                if value:
                    checks["authorized"] = value
                self.checks(checks)
                output = self.run_cli()
                self.assertIn(f"보통 · {expected}", output)
                self.assertNotIn("재검증 통과", output)

    def test_recheck_must_match(self):
        self.write("internal.json", [BASE])
        for change in [
            {"id": "old"},
            {"control": "proxy"},
            {"evidence": ""},
            {"checks": {"typo": "pass"}},
            {"checks": {"isolated": True}},
        ]:
            with self.subTest(change=change):
                row = {"id": "DOC-7", "control": "tenant", "evidence": "CI-7", "checks": {}}
                row.update(change)
                self.write("recheck.json", {"revision": "release", "results": [row]})
                self.run_cli(error=True)

    def test_bad_input_never_produces_partial_report(self):
        self.write("external.json", [BASE])
        for bad in [
            [BASE, BASE],
            [dict(BASE, control="proxy")],
            [dict(BASE, severity="mystery")],
            [dict(BASE, title="\u202etitle")],
            [dict(BASE, verdict=[])],
            {},
            None,
        ]:
            with self.subTest(bad=bad):
                self.write("internal.json", bad)
                self.run_cli("--html", "unexpected.html", error=True)
                self.assertFalse((self.root / "unexpected.html").exists())

    def test_duplicate_keys(self):
        (self.inputs / "internal.json").write_text('[{"id":"1","id":"2"}]', encoding="utf-8")
        self.assertIn("중복 키", self.run_cli(error=True))

    def test_symlinks_refused(self):
        target = self.root / "elsewhere.json"
        target.write_text("[]", encoding="utf-8")
        (self.inputs / "external.json").symlink_to(target)
        self.assertIn("심볼릭 링크", self.run_cli(error=True))

    def test_no_raw_content_in_console_or_ledger(self):
        self.write(
            "findings.json", [dict(CF, title="<script>alert(123)</script>", description="private-data")]
        )
        folder = self.root / "data"
        for _ in range(2):
            out = self.run_cli("--save-to", str(folder))
            self.assertNotIn("private-data", out)
            self.assertNotIn("alert", out)
            self.assertNotIn("DOC-7", out)
        self.assertEqual(len(list(folder.iterdir())), 2)
        for run in folder.iterdir():
            report = (run / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("<script>", report)
            self.assertIn("&lt;script&gt;", report)
            self.assertNotIn("private-data", report)
            ledger = run / "ledger.json"
            data = ledger.read_text(encoding="utf-8")
            self.assertNotIn("private-data", data)
            self.assertNotIn("alert", data)
            self.assertEqual(json.loads(data)["issues"][0]["id"], "DOC-7")
            if os.name == "posix":
                self.assertEqual(ledger.stat().st_mode & 0o077, 0)

    def test_existing_output_is_preserved(self):
        path = self.root / "result.html"
        path.write_text("original", encoding="utf-8")
        self.run_cli("--demo", "--html", str(path), error=True)
        self.assertEqual(path.read_text(encoding="utf-8"), "original")

    def test_rejected_public_build_still_redacts_other_saved_findings(self):
        marker = "SYNTHETIC-PRIVATE-MARKER"
        self.write(
            "external.json",
            [
                dict(BASE, id="old-build", control="public-build", verdict="rejected"),
                dict(BASE, id=marker, title=marker),
            ],
        )
        self.write(
            "recheck.json",
            {
                "revision": marker,
                "results": [{"id": marker, "control": "tenant", "evidence": marker, "checks": {}}],
            },
        )
        folder = self.root / "saved"
        out = self.run_cli("--save-to", str(folder))
        (run,) = folder.iterdir()
        raw = (run / "ledger.json").read_text(encoding="utf-8")
        html = (run / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(marker, raw + html + out)
        ledger = json.loads(raw)
        self.assertTrue(ledger["redacted"])
        self.assertEqual(ledger["rejected"], 1)
        self.assertEqual([item["id"] for item in ledger["issues"]], ["ISSUE-1"])

    def test_public_build_redaction_without_deployment(self):
        key = "SYNTHETIC-MARKER"
        self.write("external.json", [dict(BASE, id=key, title=key, control="public-build")])
        row = {
            "id": key,
            "control": "public-build",
            "evidence": key,
            "checks": {"clean": "pass", "revoked": "pass", "functional": "pass"},
        }
        self.write("recheck.json", {"revision": key, "results": [row]})
        folder = self.root / "data"
        output = self.run_cli("--save-to", str(folder))
        self.assertIn("전체 범위 미확정", output)
        self.assertIn("독립 확인 대기", output)
        self.assertNotIn(key, output)
        for path in folder.glob("review-*/*"):
            self.assertNotIn(key, path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
