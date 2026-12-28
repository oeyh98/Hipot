"""End-to-end account CI checks. Only synthetic properties and local files."""

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree as ET

from test_features import PRIVATE, ROOT, samples


def field(group, name):
    return group.find(f"properties/property[@name='guard.{name}']")


def passing_suite():
    suite = ET.Element("testsuite", name=PRIVATE, tests="4", failures="0", errors="0", skipped="0")
    data = samples("project")["account-checks.json"]
    row = data["results"][0]
    props = ET.SubElement(suite, "properties")
    sessions = row.pop("sessions")
    for name, value in dict(row, project=data["project"]).items():
        ET.SubElement(props, "property", name="guard." + name, value=str(value))
    for session in sessions:
        case = ET.SubElement(suite, "testcase", name=PRIVATE, classname=PRIVATE)
        props = ET.SubElement(case, "properties")
        for tenant, status in session.pop("reads").items():
            session["read_" + tenant] = status
        for name, value in session.items():
            ET.SubElement(props, "property", name="guard." + name, value=str(value))
        ET.SubElement(case, "system-out").text = PRIVATE
        ET.SubElement(case, "system-err").text = PRIVATE
    field(suite.find("testcase"), "subject").set("value", "91033781")
    return suite


class CITests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix="guard junit ")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.suite = passing_suite()
        self.cases = self.suite.findall("testcase")
        self.files = samples("ci")

    def run_gate(self, code, *, xml=True, flags=("--ci-accounts",)):
        run = TemporaryDirectory(dir=self.work)
        self.addCleanup(run.cleanup)
        root = Path(run.name)
        inputs = root / "security-reports"
        inputs.mkdir()
        if xml:
            (inputs / "account-junit.xml").write_bytes(ET.tostring(self.suite))
        for name, value in self.files.items():
            path = inputs / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(value, bytes):
                path.write_bytes(value)
            elif value is None:
                path.symlink_to(root)
            else:
                path.write_text(json.dumps(value), encoding="utf-8")
        saved = root / "saved"
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                str(ROOT / "scripts/review.py"),
                *flags,
                "--save-to",
                str(saved),
            ],
            cwd=root,
            text=True,
            capture_output=True,
            timeout=10,
        )
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, code, output)
        self.assertNotIn("Traceback", output)
        for token in (PRIVATE, "91033781"):
            self.assertNotIn(token, output)
        if code == 2:
            self.assertFalse(saved.exists())
            return
        (folder,) = saved.iterdir()
        raw = (folder / "ledger.json").read_text(encoding="utf-8")
        html = (folder / "report.html").read_text(encoding="utf-8")
        for token in (PRIVATE, "91033781"):
            self.assertNotIn(token, raw + html)
        ledger = json.loads(raw)
        self.assertEqual(ledger["version"], 12)
        if "--ci-accounts" in flags:
            self.assertEqual(ledger["account_gate"]["code"], code)
            for text in (output, html):
                self.assertIn(f"종료 코드 {code}", text)
        else:
            self.assertIsNone(ledger["account_gate"])
        return ledger, output

    def mark(self, index, marker):
        ET.SubElement(self.cases[index], marker, message=PRIVATE).text = PRIVATE
        self.suite.set({"failure": "failures", "error": "errors", "skipped": "skipped"}[marker], "1")

    def test_positive_and_negative_access_are_independently_required(self):
        data, out = self.run_gate(0)
        self.assertEqual(data["accounts"]["status"], "verified")
        self.assertEqual(data["account_gate"]["passed"], 1)
        self.assertEqual(out.count("견적서 차단"), 4)
        self.assertEqual(out.count("견적서 허용"), 4)
        field(self.cases[3], "read_A").set("value", "allowed")
        data, out = self.run_gate(1)
        self.assertEqual(data["accounts"]["status"], "fix")
        self.assertIn("B사 관리자의 A사", out)
        field(self.cases[3], "read_A").set("value", "denied")
        field(self.cases[3], "read_B").set("value", "denied")
        self.mark(3, "failure")
        data, _ = self.run_gate(1)
        self.assertEqual(data["accounts"]["status"], "restore")

    def test_skipped_and_broken_tests_never_count_as_denials(self):
        self.mark(0, "skipped")
        self.mark(2, "error")
        field(self.cases[0], "subject").set("value", "102")
        data, out = self.run_gate(3)
        accounts = data["accounts"]["records"][0]["accounts"]
        self.assertEqual([item["assessed"] for item in accounts], [False, True, False, True])
        self.assertEqual([item["junit"] for item in accounts], ["skipped", "passed", "error", "passed"])
        self.assertEqual(accounts[2]["reads"], {})
        self.assertIn("시험 오류", out)
        self.assertIn("미실시", out)

    def test_unexplained_failure_is_not_a_success(self):
        self.mark(1, "failure")
        data, out = self.run_gate(3)
        self.assertEqual(data["accounts"]["status"], "conflict")
        self.assertIn("JUnit 실패 원인", out)

    def test_missing_observations_and_missing_cases(self):
        self.cases[0].find("properties").remove(field(self.cases[0], "read_B"))
        self.assertEqual(self.run_gate(3)[0]["accounts"]["status"], "missing")
        self.suite.remove(self.cases[0])
        self.suite.set("tests", "3")
        self.run_gate(3)
        self.run_gate(3, xml=False)

    def test_failed_login_and_unexpected_roles_cannot_establish_isolation(self):
        field(self.cases[0], "signup").set("value", "fail")
        field(self.cases[1], "role").set("value", "member")
        data, _ = self.run_gate(1)
        record = data["accounts"]["records"][0]
        self.assertEqual(record["areas"], {"authentication": "fix", "isolation": "missing"})
        self.assertFalse(record["accounts"][0]["assessed"])
        self.assertFalse(record["accounts"][1]["assessed"])

    def test_missing_policy_stale_and_wrong_run(self):
        policy = self.files.pop("account-policy.json")
        self.run_gate(3)
        self.files["account-policy.json"] = policy
        field(self.suite, "build").set("value", "41")
        self.assertEqual(self.run_gate(3)[0]["accounts"]["status"], "retest")
        field(self.suite, "build").set("value", "42")
        field(self.suite, "run").set("value", PRIVATE)
        self.assertEqual(self.run_gate(3)[0]["accounts"]["status"], "unverified")

    def test_reject_ambiguous_or_malformed_suites(self):
        for key, value in (("tests", "5"), ("failures", "1"), ("errors", "1"), ("skipped", "1")):
            with self.subTest(key=key):
                old = self.suite.get(key)
                self.suite.set(key, value)
                self.run_gate(2)
                self.suite.set(key, old)
        field(self.cases[1], "account").set("value", "1")
        self.run_gate(2)
        self.suite = passing_suite()
        props = self.suite.find("properties")
        props.append(deepcopy(field(self.suite, "run")))
        self.run_gate(2)
        self.suite = passing_suite()
        self.suite.find("testcase").set("status", "notrun")
        self.run_gate(2)
        self.suite = passing_suite()
        self.suite.find("testcase").set("result", "skipped")
        self.run_gate(2)
        self.suite = passing_suite()
        ET.SubElement(self.suite.find("testcase/system-out"), "failure")
        self.run_gate(2)
        self.suite = passing_suite()
        ET.SubElement(self.suite.find("testcase"), "rerunFailure")
        self.run_gate(2)
        self.suite = passing_suite()
        ET.SubElement(self.suite.find("properties"), "property", name="guard.password", value=PRIVATE)
        self.run_gate(2)

    def test_refuse_nested_external_and_invalid_input_before_saving(self):
        raw = ET.tostring(self.suite)
        for value in (
            None,
            b"",
            b"\xff",
            b"<testsuite>",
            b"x" * (4 * 1024 * 1024 + 1),
            b'<!DOCTYPE testsuite [<!ENTITY marker "synthetic">]>' + raw,
            ("<!DOCTYPE testsuite SYSTEM '" + PRIVATE + "'>").encode() + raw,
            b"<testsuites>" + raw + raw + b"</testsuites>",
            b"<testsuites><testsuite><testsuite/></testsuite></testsuites>",
        ):
            self.files["account-junit.xml"] = value
            self.run_gate(2, xml=False)

    def test_json_alternative_and_conflicting_inputs(self):
        self.files["account-checks.json"] = samples("project")["account-checks.json"]
        self.run_gate(2)
        self.run_gate(0, xml=False)
        self.files["account-checks.json"] = samples("accounts")["account-checks.json"]
        self.run_gate(1, xml=False)
        self.run_gate(0, xml=False, flags=())

    def test_demo_and_lab_cannot_satisfy_ci(self):
        self.run_gate(2, flags=("--demo-ci", "--ci-accounts"))
        self.run_gate(2, flags=("--lab", "--ci-accounts"))

    def test_multiple_apps_require_every_in_scope_profile(self):
        profile = samples("project")["project-scope.json"]
        policy = self.files.pop("account-policy.json")
        first = {key: profile[key] for key in ("app", "environment", "artifact", "build")}
        first["files"] = []
        second = dict(first, app="admin")
        self.files = {
            "deployment.json": {"project": profile["project"], "targets": [first, second]},
            "apps/1/project-scope.json": profile,
            "apps/1/account-policy.json": policy,
            "apps/1/account-junit.xml": ET.tostring(self.suite),
        }
        data, out = self.run_gate(3, xml=False)
        self.assertEqual(data["account_gate"]["pending"], 1)
        self.assertIn("account-junit.xml", out)
        other = deepcopy(profile)
        other["app"] = "admin"
        other["features"]["accounts"] = "unused"
        other["exclusions"]["accounts"] = {"reason": "absent", "evidence": PRIVATE}
        self.files["apps/2/project-scope.json"] = other
        data, out = self.run_gate(0, xml=False)
        self.assertEqual(data["account_gate"]["excluded"], 1)
        self.assertIn("account-junit.xml · 제출 기준 충족", out)
        other["exclusions"].pop("accounts")
        self.run_gate(3, xml=False)

    def test_account_pass_does_not_clear_web_block_or_cover_other_apps(self):
        web = samples("")
        for name in ("deployment.json", "coverage.json", "key-policy.json"):
            self.files[name] = web[name]
        deployment = web["deployment.json"]
        customer, admin, _ = deployment["targets"]
        deployment["targets"] = [admin]
        web["key-policy.json"]["keys"] = [{"ref": "demo-2", "purpose": "server"}]
        web["coverage.json"]["results"] = [web["coverage.json"]["results"][1]]
        binding = dict(
            project=deployment["project"], **{k: admin[k] for k in ("app", "environment", "artifact")}
        )
        self.files["account-policy.json"].update(binding)
        for name, value in binding.items():
            field(self.suite, name).set("value", value)
        data, out = self.run_gate(0)
        self.assertEqual(data["keys"]["decision"], "block")
        self.assertIn("배포 차단", out)
        deployment["targets"].append(customer)
        data, _ = self.run_gate(3)
        self.assertEqual(data["account_gate"]["pending"], 1)

    def test_exclusions_and_unrelated_inputs_alone_do_not_pass(self):
        profile = samples("project")["project-scope.json"]
        profile["features"]["accounts"] = "unused"
        profile["exclusions"]["accounts"] = {"reason": "disabled", "evidence": PRIVATE}
        self.files = {"project-scope.json": profile}
        data, _ = self.run_gate(3, xml=False)
        self.assertEqual(data["account_gate"]["excluded"], 1)
        self.files = {"external.json": []}
        self.run_gate(3, xml=False)
