"""End-to-end release decisions from synthetic, local, redacted records only."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

PLUGIN = Path(__file__).resolve().parents[1]
MARKER = "SYNTHETIC-PRIVATE-MARKER"


def sample(name):
    return json.loads((PLUGIN / "examples" / name).read_text(encoding="utf-8"))


class KeyTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.deployment = sample("deployment.json")
        self.coverage = sample("coverage.json")
        self.policy = sample("key-policy.json")
        self.customer, self.admin, self.share = self.coverage["results"]
        # Start with three matching builds and two correctly restricted public keys.
        self.share.update(build=42, artifact="web-3-42", run="run-203")
        self.first, self.second = self.policy["keys"]
        self.second["granted"].pop()
        self.files = {
            "deployment.json": self.deployment,
            "coverage.json": self.coverage,
            "key-policy.json": self.policy,
        }

    def review(self, expected):
        with TemporaryDirectory(dir=self.work) as tmp:
            cwd = Path(tmp)
            inputs = cwd / "security-reports"
            inputs.mkdir()
            for filename, data in self.files.items():
                (inputs / filename).write_text(json.dumps(data), encoding="utf-8")
            folder = cwd / "out"
            run = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(PLUGIN / "scripts/review.py"),
                    "--save-to",
                    str(folder),
                ],
                cwd=cwd,
                text=True,
                capture_output=True,
                timeout=10,
            )
            self.assertNotIn(MARKER, run.stdout + run.stderr)
            self.assertNotIn("Traceback", run.stderr)
            if expected == "invalid":
                self.assertEqual(run.returncode, 2)
                self.assertFalse(run.stdout)
                self.assertFalse(folder.exists())
                return
            self.assertEqual(run.returncode, 0, run.stderr)
            (saved,) = folder.iterdir()
            report = (saved / "report.html").read_text(encoding="utf-8")
            ledger = (saved / "ledger.json").read_text(encoding="utf-8")
            self.assertNotIn(MARKER, report + ledger)
            result = json.loads(ledger)
            self.assertTrue(result["redacted"])
            self.assertEqual(result["keys"]["decision"], expected)
            self.assertIn(run.stdout.splitlines()[1], report)
            for output in (run.stdout, report):
                for item in result["keys"]["findings"]:
                    for detail in item["locations"] + item["reasons"]:
                        self.assertIn(detail, output)
                if expected != "clear":
                    self.assertNotIn("검사 범위 내 비밀값 노출 미발견", output)
                if expected == "block":
                    self.assertIn("배포 차단", output)
                    self.assertNotIn("배포 보류", output)
                if expected == "hold":
                    self.assertIn("배포 보류", output)
            return run.stdout, result["keys"]

    def add_server_ref(self):
        self.policy["keys"].append({"ref": MARKER, "purpose": "server"})

    def test_public_read_only_and_approved_keys(self):
        out, review = self.review("clear")
        self.assertIn("검사 범위 내 비밀값 노출 미발견", out)
        self.assertIn("공개 자료 열람 기록만 확인", out)
        self.assertNotIn("악용 확인", out)
        self.assertEqual([item["decision"] for item in review["findings"]], ["allowed", "allowed"])
        self.assertEqual(len(review["findings"][0]["locations"]), 3)

    def test_no_keys_requires_explicit_empty_observations(self):
        del self.files["key-policy.json"]
        for target in self.coverage["results"]:
            target["web"] = dict.fromkeys(target["web"], [])
            for entry in target["files"]:
                entry["refs"] = []
        out, review = self.review("clear")
        self.assertFalse(review["findings"])
        self.assertIn("검사 범위 내 비밀값 노출 미발견", out)
        del self.customer["files"][2]["refs"]
        del self.admin["web"]["cache"]
        del self.share["web"]["source"]
        out, _ = self.review("hold")
        self.assertIn("지연 로딩 청크 키 검사 미제출", out)
        self.assertIn("캐시 미검사", out)
        self.assertIn("프론트 소스 미검사", out)

    def test_change_only_is_not_proof_of_delivery(self):
        self.add_server_ref()
        self.customer["web"]["public_env"] = [MARKER]
        out, _ = self.review("hold")
        self.assertIn("변경 검토에서만 발견", out)
        self.assertNotIn("배포 차단", out)
        self.customer["files"][2]["refs"] = [MARKER]
        out, result = self.review("block")
        self.assertIn("지연 로딩 청크", out)
        self.assertEqual(result["findings"][0]["decision"], "block")

    def test_clean_source_does_not_override_artifact_or_browser_evidence(self):
        self.add_server_ref()
        for record, index in [(self.customer, 2), (self.customer, 4), (self.share, 3)]:
            with self.subTest(file=index):
                record["files"][index]["refs"] = [MARKER]
                self.review("block")
                record["files"][index]["refs"] = []
        for field in ("initial", "ssr", "api", "storage", "cache", "errors", "analytics"):
            with self.subTest(browser=field):
                self.share["web"][field] = [MARKER]
                self.review("block")
                self.share["web"][field] = []

    def test_block_survives_other_gaps_and_duplicate_evidence(self):
        self.add_server_ref()
        self.coverage["results"].pop()
        self.coverage["results"].append(deepcopy(self.customer))
        self.customer["files"][2]["refs"] = [MARKER]
        self.admin["files"][0] = {"id": "file-1", "status": "failed", "reason": "unreadable"}
        self.second["state"] = "stale"
        out, result = self.review("block")
        self.assertIn("공유 페이지", out)
        self.assertIn("검사 기록 중복", out)
        self.assertIn("읽기 실패", out)
        self.assertIn("권한 확인 대기", out)
        self.assertEqual(result["findings"][0]["decision"], "block")
        self.assertTrue(result["gaps"])

    def test_unlisted_file_keeps_key_evidence_without_asserting_delivery(self):
        self.add_server_ref()
        self.customer["files"].append({"id": MARKER, "status": "checked", "refs": [MARKER]})
        out, review = self.review("hold")
        self.assertIn("목록 외 파일", out)
        self.assertIn("실제 배포 포함 여부", out)
        self.assertNotIn("변경 검토에서만 발견", out)
        self.assertNotIn("배포 차단", out)
        finding = review["findings"][0]
        self.assertEqual((finding["decision"], finding["purpose"]), ("hold", "서버 전용"))
        self.assertIn("목록 외 파일", finding["locations"])
        self.assertEqual(review["targets"], ["hold", "clear", "clear"])
        self.customer["web"]["ssr"] = [MARKER]
        _, review = self.review("block")
        self.assertCountEqual(review["findings"][0]["locations"], ["목록 외 파일", "서버 렌더링"])

    def test_unlisted_observation_stays_bound_to_the_matching_artifact(self):
        self.add_server_ref()
        self.customer["files"].append({"id": MARKER, "status": "checked", "refs": [MARKER]})
        self.customer["artifact"] = "another-artifact"
        _, review = self.review("hold")
        self.assertFalse(any(item["purpose"] == "서버 전용" for item in review["findings"]))

    def test_scope_mismatch_cannot_confirm_or_clear_current_release(self):
        self.add_server_ref()
        self.share["web"]["ssr"] = [MARKER]
        for field, value in [
            ("build", 41),
            ("source", "other"),
            ("artifact", "other"),
            ("run", "old"),
            ("environment", "preview"),
            ("rule_version", 2),
        ]:
            with self.subTest(field=field):
                old = self.share[field]
                self.share[field] = value
                out, _ = self.review("hold")
                self.assertNotIn("배포 차단", out)
                self.share[field] = old
        del self.files["deployment.json"]
        self.assertIn("전체 범위 미확정", self.review("hold")[0])

    def test_actual_grants_are_compared_as_whole_tuples(self):
        approved = self.second["allowed"][0]
        self.second["allowed"].append(dict(approved, api="other", operation="write"))
        self.second["granted"].append(dict(approved, operation="write"))
        out, review = self.review("hold")
        self.assertIn("미승인 조합", out)
        self.assertEqual(
            [(f["target"], f["decision"]) for f in review["findings"]], [(2, "hold"), (1, "allowed")]
        )
        for field, value in [
            ("app", "another"),
            ("environment", "preview"),
            ("api", "extra"),
            ("operation", "delete"),
            ("data", "private"),
        ]:
            with self.subTest(field=field):
                self.second["granted"][1] = dict(approved, **{field: value})
                self.assertIn("승인 범위를 넘는 권한", self.review("hold")[0])

    def test_one_apps_approval_cannot_authorize_another(self):
        self.share["web"]["initial"] = [self.first["ref"]]
        out, review = self.review("hold")
        self.assertIn("이 앱·환경의 공개 승인 없음", out)
        occurrences = {f["target"]: f["decision"] for f in review["findings"] if f["number"] == 1}
        self.assertEqual(occurrences, {1: "allowed", 3: "hold"})

    def test_missing_stale_and_wrong_project_policy(self):
        for field in ("state", "purpose", "allowed", "granted"):
            with self.subTest(field=field):
                old = self.first.pop(field)
                self.review("hold")
                self.first[field] = old
        self.policy["project"] = MARKER
        self.assertIn("프로젝트 불일치", self.review("hold")[0])
        del self.files["key-policy.json"]
        self.assertIn("용도 미확인", self.review("hold")[0])

    def test_confirmed_usage_is_independent_of_scope(self):
        self.second["usage"] = "confirmed_abuse"
        out, _ = self.review("hold")
        self.assertIn("제출된 사고 기록에 악용 확인", out)
        self.assertNotIn("승인 범위를 넘는 권한", out)

    def test_all_surfaces_and_legacy_fields_redacted(self):
        self.add_server_ref()
        self.customer["web"] = dict.fromkeys(self.customer["web"], [MARKER])
        for item in self.customer["files"]:
            item["refs"] = [MARKER]
        self.files["external.json"] = [
            {
                "id": MARKER,
                "title": MARKER,
                "control": "public-build",
                "severity": "high",
                "verdict": "confirmed",
            }
        ]
        self.files["recheck.json"] = {
            "revision": MARKER,
            "results": [
                {
                    "id": MARKER,
                    "control": "public-build",
                    "evidence": MARKER,
                    "checks": {"clean": "pass"},
                }
            ],
        }
        _, review = self.review("block")
        self.assertEqual(len(review["findings"][0]["locations"]), 17)

    def test_reject_invalid_nested_fields_without_reflecting_them(self):
        self.policy["keys"].append(dict(self.first))
        self.review("invalid")
        self.policy["keys"].pop()
        for change in (
            {"usage": MARKER},
            {"purpose": []},
            {"allowed": [{"app": MARKER}]},
            {MARKER: True},
        ):
            with self.subTest(field=list(change)[0]):
                self.policy["keys"][0] = dict(self.first, **change)
                self.review("invalid")
        self.policy["keys"][0] = self.first
        self.share["files"][0]["refs"] = MARKER
        self.review("invalid")
        self.share["files"][0]["refs"] = []
        self.share["web"] = {MARKER: []}
        self.review("invalid")
