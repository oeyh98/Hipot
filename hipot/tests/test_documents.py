"""Synthetic quote review through the packaged command, including mixed legacy inputs."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
MARKER = "PRIVATE-SYNTHETIC-QUOTE"


def samples(directory):
    return {
        path.name: json.loads(path.read_text(encoding="utf-8"))
        for path in (ROOT / "examples" / directory).glob("*.json")
    }


class DocumentTests(unittest.TestCase):
    def setUp(self):
        self.files = samples("document")
        self.policy = self.files["document-policy.json"]
        self.results = self.files["document-checks.json"]["results"]
        self.row = self.results[0]
        self.checks = self.row["checks"]
        self.seen = self.row["observed"]
        # Begin each test with a clean synthetic run.
        self.checks["revoked"] = "pass"
        self.seen["analytics"] = ["event"]

    def review(self, expected):
        with TemporaryDirectory(prefix="hipot quotes ") as tmp:
            work = Path(tmp)
            inputs = work / "security-reports"
            inputs.mkdir()
            for name, data in self.files.items():
                (inputs / name).write_text(json.dumps(data), encoding="utf-8")
            output = work / "output"
            run = subprocess.run(
                [sys.executable, "-I", "-B", str(ROOT / "scripts/review.py"), "--save-to", str(output)],
                cwd=work,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotIn(MARKER, run.stdout + run.stderr)
            self.assertNotIn("Traceback", run.stderr)
            if expected == "invalid":
                self.assertEqual(run.returncode, 2)
                self.assertFalse(run.stdout)
                self.assertFalse(output.exists())
                return
            self.assertEqual(run.returncode, 0, run.stderr)
            (folder,) = output.iterdir()
            html = (folder / "report.html").read_text(encoding="utf-8")
            raw = (folder / "ledger.json").read_text(encoding="utf-8")
            self.assertNotIn(MARKER, raw + html)
            ledger = json.loads(raw)
            self.assertTrue(ledger["redacted"])
            self.assertEqual(ledger["recommendation"], run.stdout.splitlines()[1])
            self.assertIn(ledger["recommendation"], html)
            review = ledger["documents"]
            self.assertEqual(review["status"], expected)
            for action in review["actions"]:
                self.assertIn(action, run.stdout)
                self.assertIn(action, html)
            if expected != "verified":
                self.assertNotIn("제출된 검사 기준 충족", run.stdout + html)
            return run.stdout, ledger

    def test_requirement_and_run_are_bound_to_a_specific_feature(self):
        out, ledger = self.review("verified")
        doc = ledger["documents"]
        self.assertIsNone(ledger["scope"])
        self.assertIsNone(ledger["keys"])
        self.assertNotIn("전체 범위 미확정", out)
        self.assertIn("운영 담당자 확인 필요", out)
        self.assertEqual((doc["question"]["id"], doc["question"]["version"]), (17, 2))
        self.assertEqual((doc["rule"], doc["rule_version"]), ("tenant.document.read", 1))
        self.assertEqual((doc["target"]["build"], doc["evidence"]), (42, 1))

    def test_access_denials_and_legitimate_read_failures_are_distinct(self):
        for name in self.checks:
            with self.subTest(check=name):
                self.checks[name] = "fail"
                expected = "restore" if name in ("active", "authorized") else "fix"
                out, ledger = self.review(expected)
                row = ledger["documents"]["records"][0]
                self.assertEqual(row["checks"][name], "fail")
                if name == "authorized":
                    self.assertIn("다른 고객사 견적서 차단 통과", out)
                    self.assertIn("소속 고객의 정상 조회 실패", out)
                self.checks[name] = "pass"
        self.checks.update(isolated="fail", authorized="fail")
        out, _ = self.review("fix")
        self.assertIn("소유 고객사를 대조", out)
        self.assertIn("정상 로그인과 견적서 조회를 복구", out)

    def test_permission_is_channel_specific(self):
        self.seen["analytics"].append("email")
        out, ledger = self.review("fix")
        self.assertIn("분석 이벤트 · 미승인 필드 — 2번 이메일", out)
        channels = ledger["documents"]["records"][0]["channels"]
        self.assertEqual(
            [channels[c]["status"] for c in ("screen", "api", "analytics")], ["pass", "pass", "fail"]
        )
        self.seen["screen"].append(MARKER)
        self.seen["api"].append("phone")
        out, _ = self.review("fix")
        self.assertIn("기타 필드", out)
        self.assertIn("전화번호", out)

    def test_missing_and_explicit_empty_results_differ(self):
        self.seen["analytics"] = []
        self.review("verified")
        del self.seen["analytics"]
        del self.policy["allowed"]["screen"]
        self.checks["expired"] = "skip"
        del self.checks["isolated"]
        out, _ = self.review("missing")
        for label in (
            "허용 목록 미제출",
            "전달 기록 미제출",
            "만료 세션 차단 미실시",
            "다른 고객사 견적서 차단 미제출",
        ):
            self.assertIn(label, out)

    def test_stale_results_do_not_pass_and_remain_in_history(self):
        for field, value in (
            ("app", "admin"),
            ("environment", "preview"),
            ("build", 41),
            ("artifact", "other"),
            ("rule_version", 2),
        ):
            with self.subTest(field=field):
                old = self.row[field]
                self.row[field] = value
                self.review("retest")
                self.row[field] = old
        old = deepcopy(self.row)
        old.update(build=41, artifact="old")
        old["checks"]["isolated"] = "fail"
        self.results.insert(0, old)
        out, ledger = self.review("verified")
        self.assertIn("빌드 41 · 이번 판정 제외", out)
        self.assertEqual(ledger["documents"]["evidence"], 2)
        self.assertEqual(ledger["documents"]["records"][0]["checks"]["isolated"], "fail")
        self.files["document-checks.json"]["project"] = "other"
        self.review("retest")

    def test_unverified_sources_and_unsupported_rules_do_not_pass(self):
        for field in ("source", "run"):
            old = self.row.pop(field)
            self.assertIn("제출 결과 통과 · 독립 확인 대기", self.review("unverified")[0])
            self.row[field] = MARKER
            self.review("unverified")
            self.row[field] = old
        self.row["rule_version"] = self.policy["rule_version"] = 99
        self.review("retest")

    def test_missing_files_and_conflicting_rows(self):
        conflicting = deepcopy(self.row)
        conflicting["checks"]["authorized"] = "fail"
        self.results.append(conflicting)
        _, ledger = self.review("conflict")
        self.assertIsNone(ledger["documents"]["evidence"])
        self.assertEqual(len(ledger["documents"]["records"]), 2)
        policy = self.files.pop("document-policy.json")
        self.review("missing")
        self.files["document-policy.json"] = policy
        self.files.pop("document-checks.json")
        self.review("missing")

    def test_unverified_failure_cannot_be_hidden_by_passing_record(self):
        other = deepcopy(self.row)
        other["source"] = "different-source"
        other["checks"]["isolated"] = "fail"
        self.results.append(other)
        out, ledger = self.review("conflict")
        self.assertIn("같은 산출물에 실패 보고", out)
        self.assertEqual(ledger["documents"]["evidence"], 1)

    def test_legacy_markers_are_not_echoed_and_malformed_inputs_stop_safely(self):
        self.files["external.json"] = [
            {
                "id": MARKER,
                "title": MARKER,
                "control": "tenant",
                "severity": "medium",
                "verdict": "confirmed",
            }
        ]
        self.policy["run"] = self.row["run"] = MARKER
        self.seen["screen"].append(MARKER)
        self.policy["allowed"]["screen"].append(MARKER)
        self.review("verified")
        for item, field, value in (
            (self.checks, "authorized", MARKER),
            (self.policy["question"], "version", True),
            (self.policy, "app", []),
            (self.row, "build", True),
            (self.seen, "api", [{}]),
            (self.seen, "screen", [MARKER, MARKER]),
            (self.row, "observed", {MARKER: []}),
            (self.row, "checks", {"unknown": MARKER}),
        ):
            with self.subTest(field=field):
                old = item[field]
                item[field] = value
                self.review("invalid")
                item[field] = old

    def test_mixed_release_is_scoped_and_a_key_block_stays_first(self):
        self.files.update(samples("fix"))
        self.assertIn("배포 목록과 견적서 검토 대상 불일치", self.review("retest")[0])
        for key in ("document-policy.json", "document-checks.json"):
            self.files[key]["project"] = "demo-fix"
        self.policy.update(environment="production", artifact="demo-web-42")
        self.row.update(environment="production", artifact="demo-web-42")
        self.checks["revoked"] = "fail"
        out, ledger = self.review("fix")
        self.assertIn("견적서 조회", ledger["recommendation"])
        self.assertEqual(ledger["keys"]["decision"], "clear")
        self.files["coverage.json"]["results"][0]["web"]["ssr"] = [MARKER]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": MARKER, "purpose": "server"}],
        }
        out, ledger = self.review("fix")
        self.assertIn("배포 차단", ledger["recommendation"])
        self.assertIn("계정 회수 후 기존 세션 차단 실패", out)
