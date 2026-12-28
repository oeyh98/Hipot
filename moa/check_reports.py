"""Exercise Guard's CLI with copies of evidence produced by this run of the local demo."""

import csv
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree as ET


def verify(guard, reports, html, *, browser=False):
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
            summary = html.read_text(encoding="utf-8").split("</section>")[0]
            self.assertIn("웹 키 검사 · 배포 보류", summary)
            self.assertIn("계정 CI와 별도", summary)
            self.assertIn("브라우저 기록", summary)
            self.assertIn("변경 검토 기록", summary)
            confirmed = {
                key for key, area in ledger["project"]["areas"].items() if area["status"] == "verified"
            }
            self.assertEqual(confirmed, {"02", "03", "06"})
            self.assertEqual(ledger["scope"]["state"], "complete")
            self.assertEqual(ledger["scope"]["targets"][0]["checked_files"], 3)
            self.assertEqual(ledger["project"]["areas"]["01"]["status"], "missing")
            self.assertEqual(ledger["keys"]["decision"], "hold")
            (key,) = ledger["keys"]["findings"]
            self.assertEqual((key["purpose"], key["decision"]), ("공개용", "allowed"))
            gaps = " ".join(ledger["keys"]["gaps"])
            self.assertIn("프론트 소스 미검사", gaps)
            self.assertEqual("API 응답 미검사" in gaps, not browser)
            self.assertEqual("API 응답" in key["locations"], browser)
            (surface,) = ledger["keys"]["surfaces"]
            self.assertEqual(surface["status"], "matched")
            self.assertEqual(list(surface["changes"].values()), [None] * 5)
            self.assertEqual(len(surface["browser"]), 7)
            for field, count in surface["browser"].items():
                self.assertEqual(count, int(field == "api") if browser else None)
            self.assertTrue(ledger["redacted"])
            self.assertEqual(ledger["account_gate"]["code"], 0)
            record = ledger["accounts"]["records"][0]
            self.assertEqual(record["format"], "junit")
            self.assertEqual(record["access_coverage"], {"checked": 20, "required": 20})
            self.assertEqual(record["invite_pair_verified"], {"A": True, "B": True})
            self.assertEqual(len(record["accounts"]), 4)
            for row in record["accounts"]:
                self.assertEqual(row["junit"], "passed")
                self.assertEqual(row["reads"][row["tenant"]], "allowed")
                self.assertEqual(row["reads"]["B" if row["tenant"] == "A" else "A"], "denied")
                measured = {name: item["observed"] for name, item in row["access"].items()}
                self.assertEqual(
                    measured,
                    {
                        "invite": "allowed" if row["role"] == "admin" else "denied",
                        "write_A": row["reads"]["A"],
                        "write_B": row["reads"]["B"],
                        "after_logout": "denied",
                        "after_revoke": "denied",
                    },
                )
                self.assertTrue(all(item["status"] == "verified" for item in row["access"].values()))
                expected = int(row["role"] == "admin")
                self.assertEqual(
                    row["access"]["invite"]["measurement"],
                    dict(
                        response="accepted" if expected else "rejected",
                        created=expected,
                        matched=expected,
                    ),
                )
            document = html.read_text(encoding="utf-8")
            self.assertIn("모아 · 로컬 실습 결과", document)
            self.assertIn("배포 보류", document)
            self.assertIn("모아 빌드 회귀 검사", document)
            self.assertIn("추가 권한·세션 검사 · 판정 가능 20/20건", document)
            previous_browser = r"(?:[0-7]/7 → )?" if ledger["history"]["compared"] else ""
            previous_changes = r"(?:[0-5]/5 → )?" if ledger["history"]["compared"] else ""
            self.assertRegex(
                summary,
                f"브라우저 기록 {previous_browser}{7 if browser else 0}/7 · 변경 검토 기록 {previous_changes}0/5",
            )
            self.assertEqual("모아 브라우저 검사" in document, browser)
            if browser:
                self.assertIn("7/7개 위치 확인", document)
                self.assertIn("별도 가상 사례 11개 기대 결과 일치", document)
            self.assertIn("12개 기대 결과 일치", document)
            self.assertIn("검사 중지", document)
            self.assertIn("해결 보류", document)
            table = html.with_name("report.csv")
            with table.open(encoding="utf-8-sig", newline="") as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual(rows[0]["판정"], ledger["recommendation"])
            keys = [row["판정"] for row in rows if row["구분"] == "키 판정"]
            self.assertEqual(keys, ["설정 권한은 승인 범위 내"])
            outputs = (
                document
                + original.read_text(encoding="utf-8")
                + table.read_text(encoding="utf-8-sig")
            )
            self.assertNotIn("MOA_FIXTURE_ONLY_", outputs)
            for private in (
                "demo-admin-",
                "sample attachment",
                "guard.subject",
                "csrfmiddlewaretoken",
            ):
                self.assertNotIn(private, outputs)

        def test_repeated_results_are_quiet(self):
            replay = self.replay(0, compare=True)
            self.assertTrue(replay["history"]["compared"])
            self.assertFalse(any(replay["history"]["counts"].values()))

        def test_parallel_decisions_match_review_even_when_another_file_breaks(self):
            args = [sys.executable, "-I", "-B", str(guard / "scan.py"), "--parallel", "--json"]
            for invalid in (False, True):
                if invalid:
                    (self.inputs / "sharing-checks.json").write_text("{")
                proc = subprocess.run(args, cwd=self.work, capture_output=True, text=True, timeout=20)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                data = json.loads(proc.stdout)
                checks = data["checks"]
                self.assertEqual(checks["account"]["status"], ledger["accounts"]["status"])
                self.assertEqual(checks["account"]["access_coverage"]["checked"], 20)
                self.assertEqual(checks["document"]["status"], ledger["documents"]["status"])
                self.assertEqual(
                    checks["sharing"]["status"], "error" if invalid else ledger["sharing"]["status"]
                )
                self.assertEqual(checks["web"]["key_decision"], ledger["keys"]["decision"])
                self.assertEqual(data["decision"], "hold")
                self.assertNotIn("moa-pilot", proc.stdout)

        def set_observation(self, slot, key, value):
            path = self.inputs / "account-junit.xml"
            tree = ET.parse(path)
            case = tree.findall("testsuite/testcase")[slot]
            property_node = case.find(f"properties/property[@name='guard.{key}']")
            if property_node is None:
                props = case.find("properties")
                for part in ("response", "created", "matched"):
                    props.remove(props.find(f"property[@name='guard.{key}_{part}']"))
                property_node = ET.SubElement(props, "property", name=f"guard.{key}")
            property_node.set("value", value)
            tree.write(path, encoding="utf-8")

        def test_member_invite_violates_role_but_not_authentication(self):
            self.set_observation(0, "invite_created", "1")
            self.set_observation(0, "invite_matched", "1")
            replay = self.replay(1)
            self.assertEqual(replay["project"]["areas"]["02"]["status"], "verified")
            self.assertEqual(replay["project"]["areas"]["03"]["status"], "fix")
            record = replay["accounts"]["records"][0]
            self.assertEqual(record["invite_pair_verified"], {"A": False, "B": True})
            self.assertIn("거절 뒤 1건 생성", " ".join(record["details"]))
            check = record["accounts"][0]["access"]["invite"]
            self.assertEqual(check["invitee_signup"], "unknown")
            self.assertEqual(check["access_granted"], "unknown")

        def test_duplicate_invite_is_distinct_from_denial_and_missing_session(self):
            self.set_observation(1, "invite_created", "2")
            self.set_observation(1, "invite_matched", "2")
            self.set_observation(1, "after_logout", "skip")
            record = self.replay(1)["accounts"]["records"][0]
            self.assertIn("승인 뒤 2건 생성", " ".join(record["details"]))
            self.assertEqual(record["areas"], dict(authentication="missing", isolation="fix"))
            self.assertEqual(record["access_coverage"]["checked"], 19)

        def test_write_side_effect_is_visible_even_with_an_incomplete_session_check(self):
            self.set_observation(3, "write_A", "unexpected")
            self.set_observation(0, "after_revoke", "skip")
            replay = self.replay(1)
            self.assertEqual(replay["project"]["areas"]["02"]["status"], "missing")
            self.assertEqual(replay["project"]["areas"]["03"]["status"], "fix")
            self.assertEqual(replay["accounts"]["records"][0]["access_coverage"]["checked"], 19)

        def test_revoked_access_is_a_session_finding(self):
            self.set_observation(3, "after_revoke", "allowed")
            replay = self.replay(1)
            self.assertEqual(replay["project"]["areas"]["02"]["status"], "fix")
            self.assertEqual(replay["project"]["areas"]["03"]["status"], "verified")

        def test_skipped_write_cannot_satisfy_expanded_policy(self):
            self.set_observation(1, "write_B", "skip")
            replay = self.replay(3)
            self.assertEqual(replay["accounts"]["records"][0]["access_coverage"]["checked"], 19)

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

        def test_web_block_overrides_no_account_errors(self):
            # Reclassify the observed guide ID in a copy of the owner policy only.
            path = self.inputs / "key-policy.json"
            policy = json.loads(path.read_text())
            policy["keys"][0] = {"ref": "sample-1", "purpose": "server"}
            path.write_text(json.dumps(policy))
            replay = self.replay(0)
            self.assertEqual(replay["keys"]["decision"], "block")
            self.assertEqual(replay["project"]["areas"]["01"]["status"], "fix")
            self.assertIn("배포 차단", replay["recommendation"])

    tests = unittest.defaultTestLoader.loadTestsFromTestCase(GuardReportTests)
    print("모아와 Guard 연동 검증 · 검사 결과와 별도 복사본 사용", flush=True)
    return unittest.TextTestRunner().run(tests).wasSuccessful()
