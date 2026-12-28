"""Exercise Guard's CLI with copies of evidence produced by this run of the local demo."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree as ET


def verify(guard, reports, html):
    original = html.with_name("ledger.json")
    ledger = json.loads(original.read_text(encoding="utf-8"))

    class GuardReportTests(unittest.TestCase):
        def setUp(self):
            scratch = TemporaryDirectory(prefix="moa-guard-")
            self.addCleanup(scratch.cleanup)
            self.work = Path(scratch.name)
            self.inputs = self.work / "security-reports"
            shutil.copytree(reports, self.inputs)

        def replay(self, code, *, compare=False):
            saved = self.work / "saved"
            args = [
                sys.executable,
                "-I",
                "-B",
                str(guard / "review.py"),
                "--ci-accounts",
                "--save-to",
                str(saved),
            ]
            if compare:
                args.extend(["--previous", str(original)])
            proc = subprocess.run(args, cwd=self.work, capture_output=True, text=True, timeout=20)
            self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
            (file,) = saved.glob("review-*/ledger.json")
            result = json.loads(file.read_text(encoding="utf-8"))
            self.assertEqual(result["account_gate"]["code"], code)
            return result

        def test_only_measured_areas_pass(self):
            confirmed = {
                key for key, area in ledger["project"]["areas"].items() if area["status"] == "verified"
            }
            self.assertEqual(confirmed, {"02", "03", "06"})
            self.assertNotEqual(ledger["scope"]["state"], "complete")
            self.assertTrue(ledger["redacted"])
            self.assertEqual(ledger["account_gate"]["code"], 0)
            record = ledger["accounts"]["records"][0]
            self.assertEqual(record["format"], "junit")
            self.assertEqual(len(record["accounts"]), 4)
            for row in record["accounts"]:
                self.assertEqual(row["junit"], "passed")
                self.assertEqual(row["reads"][row["tenant"]], "allowed")
                self.assertEqual(row["reads"]["B" if row["tenant"] == "A" else "A"], "denied")
            document = html.read_text(encoding="utf-8")
            self.assertIn("모아 · 로컬 실습 결과", document)
            self.assertIn("배포 보류", document)
            for private in ("demo-admin-", "sample attachment", "guard.subject", "csrfmiddlewaretoken"):
                self.assertNotIn(private, document + original.read_text(encoding="utf-8"))

        def test_repeated_results_are_quiet(self):
            replay = self.replay(0, compare=True)
            self.assertTrue(replay["history"]["compared"])
            self.assertFalse(any(replay["history"]["counts"].values()))

        def test_skipped_account_is_not_a_denied_read(self):
            path = self.inputs / "account-junit.xml"
            tree = ET.parse(path)
            suite = tree.find("testsuite")
            suite.set("skipped", "1")
            ET.SubElement(suite.find("testcase"), "skipped")
            tree.write(path, encoding="utf-8")
            replay = self.replay(3)
            self.assertEqual(replay["accounts"]["status"], "missing")
            self.assertFalse(replay["accounts"]["records"][0]["accounts"][0]["assessed"])

        def test_unmatched_execution_is_not_accepted(self):
            path = self.inputs / "account-policy.json"
            data = json.loads(path.read_text())
            data["run"] = "different-qa-run"
            path.write_text(json.dumps(data))
            self.assertEqual(self.replay(3)["accounts"]["status"], "unverified")

        def test_missing_share_revocation_is_not_covered_by_account_pass(self):
            path = self.inputs / "sharing-checks.json"
            data = json.loads(path.read_text())
            data["results"][0]["copies"]["original"].pop("revoked")
            path.write_text(json.dumps(data))
            replay = self.replay(0)
            self.assertEqual(replay["project"]["areas"]["06"]["status"], "missing")

        def test_synthetic_web_block_overrides_no_account_errors(self):
            # Only this temporary copy gets a synthetic file and a reference, never a credential.
            manifest = self.inputs / "deployment.json"
            deployment = json.loads(manifest.read_text())
            (target,) = deployment["targets"]
            target.update(source="fixture-web", run="fixture-1", rule_version=1)
            result = dict(target, files=[{"id": "fixture-bundle", "status": "checked", "refs": ["marker"]}])
            target["files"] = [{"id": "fixture-bundle", "kind": "js"}]
            manifest.write_text(json.dumps(deployment))
            project = deployment["project"]
            (self.inputs / "coverage.json").write_text(
                json.dumps({"project": project, "results": [result]})
            )
            (self.inputs / "key-policy.json").write_text(
                json.dumps({"project": project, "keys": [{"ref": "marker", "purpose": "server"}]})
            )
            replay = self.replay(0)
            self.assertEqual(replay["keys"]["decision"], "block")
            self.assertEqual(replay["project"]["areas"]["01"]["status"], "fix")
            self.assertIn("배포 차단", replay["recommendation"])

    tests = unittest.defaultTestLoader.loadTestsFromTestCase(GuardReportTests)
    print("모아와 Guard 연동 검증 · 검사 결과와 별도 복사본 사용", flush=True)
    return unittest.TextTestRunner().run(tests).wasSuccessful()
