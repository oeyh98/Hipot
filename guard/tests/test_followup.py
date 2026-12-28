"""Checks for independent release, rollout and prior incident decisions."""

import json
import subprocess
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

PLUGIN = Path(__file__).resolve().parents[1]
MARKER = "PRIVATE-SYNTHETIC-REFERENCE"


class FollowupTests(unittest.TestCase):
    def setUp(self):
        self.files = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in (PLUGIN / "examples/fix").glob("*.json")
        }
        self.target = self.files["deployment.json"]["targets"][0]
        self.coverage = self.files["coverage.json"]["results"][0]
        self.receipt = self.files["rollout.json"]["results"][0]
        self.cases = self.files["incidents.json"]["cases"]
        self.case = self.cases[0]
        self.after = self.case["after"][0]
        self.checks = self.after["checks"]

    def run_review(self, invalid=False):
        with TemporaryDirectory() as tmp:
            cwd = Path(tmp)
            inputs = cwd / "security-reports"
            inputs.mkdir()
            for name, data in self.files.items():
                (inputs / name).write_text(json.dumps(data), encoding="utf-8")
            output = cwd / "out"
            run = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(PLUGIN / "scripts/review.py"),
                    "--save-to",
                    str(output),
                ],
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotIn(MARKER, run.stdout + run.stderr)
            self.assertNotIn("Traceback", run.stderr)
            self.assertEqual(run.returncode, 2 if invalid else 0, run.stderr)
            if invalid:
                self.assertFalse(run.stdout)
                self.assertFalse(output.exists())
                return
            (saved,) = output.iterdir()
            raw = (saved / "ledger.json").read_text(encoding="utf-8")
            html = (saved / "report.html").read_text(encoding="utf-8")
            self.assertNotIn(MARKER, raw + html)
            ledger = json.loads(raw)
            self.assertEqual(ledger["recommendation"], run.stdout.splitlines()[1])
            self.assertIn(ledger["recommendation"], html)
            self.assertTrue(ledger["redacted"])
            return run.stdout, ledger["followup"]

    def test_fix_is_releasable_before_the_incident_is_ready(self):
        out, result = self.run_review()
        self.assertIn("수정 배포 가능 · 기존 사고 미종결", out)
        self.assertIn("노출 키 폐기", out)
        incident = result["incidents"][0]
        self.assertEqual((incident["case"], incident["state"]), (17, "open"))
        self.assertEqual(incident["checks"]["revoked"], "missing")
        self.assertEqual(incident["before"]["build"], 41)
        self.assertEqual(incident["before"]["result"], "fail")
        self.assertEqual(incident["after"][0]["build"], 42)
        self.assertEqual(incident["after"][0]["checks"]["replaced"], "pass")
        self.checks["revoked"] = "pass"
        out, result = self.run_review()
        self.assertEqual(result["incidents"][0]["state"], "ready")
        self.assertIn("종결 검토 가능", out)
        self.assertIn("담당자", out)

    def test_undeployed_candidate_can_be_released_but_not_closed(self):
        self.checks["revoked"] = "pass"
        del self.files["rollout.json"]
        out, result = self.run_review()
        self.assertIn("수정 배포 가능 · 기존 사고 미종결", out)
        self.assertIn("배포 후 확인 대기", out)
        self.assertEqual(result["rollout"]["state"], "pending")
        self.assertEqual(result["incidents"][0]["state"], "open")

    def test_legacy_receipts_do_not_prove_restriction_or_alert_delivery(self):
        self.checks["revoked"] = "pass"
        del self.checks["restricted"], self.checks["alert_received"]
        out, result = self.run_review()
        incident = result["incidents"][0]
        self.assertEqual(incident["state"], "open")
        self.assertEqual(incident["checks"]["restricted"], "missing")
        self.assertEqual(incident["checks"]["alert_received"], "missing")
        self.assertIn("수정 배포 가능 · 기존 사고 미종결", out)
        self.assertIn("교체 키 권한 제한 미확인 · 이상 사용 알림 수신 미확인", out)

    def test_key_controls_are_independent_and_bound_to_receipts(self):
        self.checks.update(revoked="pass", restricted="fail", alert_received="skip")
        other = dict(self.after, checks={"alert_received": "pass"}, evidence="second", build=41)
        self.case["after"].append(other)
        out, result = self.run_review()
        self.assertIn("교체 키 권한 제한 실패 · 이상 사용 알림 수신 미실시", out)
        self.assertEqual(result["incidents"][0]["state"], "open")
        other["build"] = self.after["build"]
        self.checks.update(restricted="pass", alert_received="fail", functional="fail")
        out, result = self.run_review()
        self.assertIn("이상 사용 알림 수신 증빙 충돌 · 노출 키 폐기 통과 · 정상 기능 확인 실패", out)
        self.assertEqual(result["incidents"][0]["checks"]["alert_received"], "conflict")
        self.assertEqual(result["incidents"][0]["state"], "open")

    def test_rollout_must_match_an_independently_inspected_artifact(self):
        self.checks["revoked"] = "pass"
        for field, value in (
            ("app", "other"),
            ("environment", "preview"),
            ("build", 41),
            ("artifact", "other"),
            ("source", "other"),
        ):
            with self.subTest(field=field):
                old = self.receipt[field]
                self.receipt[field] = value
                out, result = self.run_review()
                self.assertEqual(result["rollout"]["state"], "unverified")
                self.assertIn("기존 사고 미종결", out)
                self.receipt[field] = old
        self.coverage["build"] = 41
        out, result = self.run_review()
        self.assertNotIn("수정 배포 가능", out)
        self.assertEqual(result["rollout"]["state"], "unverified")

    def test_duplicate_or_missing_receipts_are_not_a_match(self):
        self.files["rollout.json"]["results"].append(deepcopy(self.receipt))
        self.assertIn("배포 기록 중복", self.run_review()[0])
        self.files["rollout.json"]["results"].pop()
        del self.receipt["evidence"]
        del self.target["deploy_source"]
        out, result = self.run_review()
        self.assertIn("증빙 번호 미제출", out)
        self.assertIn("출처 미확인", out)
        self.assertEqual(result["rollout"]["matched"], 0)

    def test_exposure_unknown_and_prevented_are_distinct(self):
        self.after["checks"] = {"functional": "pass"}
        self.case["exposure"] = "prevented"
        out, result = self.run_review()
        self.assertNotIn("폐기", out)
        self.assertEqual(result["incidents"][0]["checks"], {"functional": "pass"})
        self.assertEqual(result["incidents"][0]["state"], "ready")
        self.case["exposure"] = "unknown"
        out, result = self.run_review()
        self.assertIn("과거 공개 여부 확인 필요", out)
        self.assertEqual(result["incidents"][0]["state"], "open")
        del self.files["incidents.json"]
        out, result = self.run_review()
        self.assertFalse(result["incidents"])
        self.assertNotIn("종결 검토 가능", out)

    def test_earlier_failure_and_later_conflicting_evidence_both_survive(self):
        self.checks.update(revoked="pass", sessions="skip", retired="fail")
        self.case["after"].append(dict(self.after, checks={"revoked": "fail"}, evidence="second"))
        out, result = self.run_review()
        incident = result["incidents"][0]
        self.assertEqual(incident["state"], "open")
        self.assertEqual(incident["checks"]["revoked"], "conflict")
        self.assertEqual([row["checks"]["revoked"] for row in incident["after"]], ["pass", "fail"])
        self.assertIn("노출 키 폐기 증빙 충돌", out)
        self.assertIn("관련 세션 검토 미실시", out)
        self.assertIn("이전 키 사용 중단 실패", out)

    def test_unbound_or_reused_evidence_cannot_prove_a_defense(self):
        self.case["after"].append(dict(self.after, checks={"restricted": "fail"}))
        for _ in range(2):
            out, result = self.run_review()
            self.assertIn("교체 키 권한 제한 미확인", out)
            self.assertEqual(result["incidents"][0]["checks"]["restricted"], "missing")
            self.assertTrue(all(row["gaps"] for row in result["incidents"][0]["after"]))
            self.case["after"].reverse()
        self.case["after"].pop()
        self.case["before"]["source"] = "unknown"
        out, result = self.run_review()
        self.assertIn("이상 사용 알림 수신 미확인", out)
        self.assertEqual(result["incidents"][0]["after"][0]["checks"]["restricted"], "pass")

    def test_reused_or_mismatched_evidence_cannot_close_incident(self):
        self.checks["revoked"] = "pass"
        for row, field, value in (
            (self.after, "build", 41),
            (self.after, "artifact", "wrong"),
            (self.after, "source", "other"),
            (self.case["before"], "source", "other"),
            (self.case["before"], "artifact", self.target["artifact"]),
            (self.after, "evidence", self.case["before"]["evidence"]),
            (self.case, "environment", "preview"),
            (self.files["incidents.json"], "project", "other"),
        ):
            with self.subTest(field=field):
                original = row[field]
                row[field] = value
                out, result = self.run_review()
                self.assertEqual(result["incidents"][0]["state"], "open")
                self.assertNotIn("종결 검토 가능", out)
                row[field] = original

    def test_reappearing_key_keeps_candidate_blocked_even_with_complete_checks(self):
        self.checks["revoked"] = "pass"
        self.case["ref"] = MARKER
        self.coverage["web"]["ssr"] = [MARKER]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": MARKER, "purpose": "server"}],
        }
        out, result = self.run_review()
        self.assertIn("배포 차단", out)
        self.assertFalse(result["incidents"][0]["removed"])
        self.assertEqual(result["incidents"][0]["state"], "open")
        grant = {
            "app": "customer",
            "environment": "production",
            "api": "demo",
            "operation": "read",
            "data": "public",
        }
        self.files["key-policy.json"]["keys"][0].update(
            purpose="public", state="current", allowed=[grant], granted=[grant]
        )
        out, result = self.run_review()
        self.assertIn("참조 번호가 충돌", out)
        self.assertFalse(result["incidents"][0]["removed"])

    def test_linked_history_only_does_not_prevent_an_emergency_fix(self):
        ref = self.case["ref"]
        self.coverage["web"]["history"] = [ref]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": ref, "purpose": "server"}],
        }
        out, _ = self.run_review()
        self.assertIn("수정 배포 가능 · 기존 사고 미종결", out)
        self.assertIn("저장소 이력에서만 발견", out)
        self.coverage["web"]["public_env"] = [ref]
        self.assertIn("배포 보류", self.run_review()[0])
        self.coverage["web"]["public_env"] = []
        self.case["before"]["source"] = "other"
        self.assertIn("배포 보류", self.run_review()[0])

    def test_confirmed_abuse_overrides_linked_history_but_not_a_delivery_block(self):
        self.checks["revoked"] = "pass"
        self.case["ref"] = MARKER
        self.coverage["web"]["history"] = [MARKER]
        self.files["key-policy.json"] = {
            "project": "demo-fix",
            "keys": [{"ref": MARKER, "purpose": "server", "usage": "confirmed_abuse"}],
        }
        out, result = self.run_review()
        self.assertIn("배포 보류", out)
        self.assertIn("악용 확인", out)
        self.assertIn("저장소 이력에서만 발견", out)
        self.assertNotIn("수정 배포 가능", out)
        self.assertEqual(result["incidents"][0]["state"], "open")
        self.coverage["web"]["ssr"] = [MARKER]
        self.assertIn("배포 차단", self.run_review()[0])

    def test_private_references_and_invalid_receipts(self):
        self.receipt["evidence"] = MARKER
        self.after["evidence"] = MARKER
        self.case["ref"] = MARKER
        self.target["incident_source"] = self.case["before"]["source"] = self.after["source"] = MARKER
        self.run_review()
        self.cases.append(deepcopy(self.case))
        self.run_review(invalid=True)
        self.cases.pop()
        for row, field, bad in (
            (self.receipt, "build", True),
            (self.case, "case", MARKER),
            (self.case, "exposure", MARKER),
            (self.after, "checks", {MARKER: "pass"}),
            (self.after, "checks", {"cdn": MARKER}),
            (self.case, "before", []),
            (self.case, "after", [None]),
        ):
            with self.subTest(field=field):
                old = row[field]
                row[field] = bad
                self.run_review(invalid=True)
                row[field] = old
