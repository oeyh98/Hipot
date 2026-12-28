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
    return group.find(f"properties/property[@name='hipot.{name}']")


def passing_suite():
    suite = ET.Element("testsuite", name=PRIVATE, tests="4", failures="0", errors="0", skipped="0")
    data = samples("project")["account-checks.json"]
    row = data["results"][0]
    props = ET.SubElement(suite, "properties")
    sessions = row.pop("sessions")
    for name, value in dict(row, project=data["project"]).items():
        ET.SubElement(props, "property", name="hipot." + name, value=str(value))
    for session in sessions:
        case = ET.SubElement(suite, "testcase", name=PRIVATE, classname=PRIVATE)
        props = ET.SubElement(case, "properties")
        for tenant, status in session.pop("reads").items():
            session["read_" + tenant] = status
        for name, value in session.items():
            ET.SubElement(props, "property", name="hipot." + name, value=str(value))
        ET.SubElement(case, "system-out").text = PRIVATE
        ET.SubElement(case, "system-err").text = PRIVATE
    field(suite.find("testcase"), "subject").set("value", "91033781")
    return suite


class CITests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix="hipot junit ")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.suite = passing_suite()
        self.cases = self.suite.findall("testcase")
        self.files = samples("ci")

    def run_gate(self, code, *, xml=True, flags=("--ci-accounts",), stdin=None):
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
            input=stdin,
            text=True,
            capture_output=True,
            timeout=10,
        )
        output = result.stdout + result.stderr
        if stdin is not None and not xml and "account-junit.xml" not in self.files:
            self.assertFalse((inputs / "account-junit.xml").exists())
            if code != 2:
                self.assertIn("계정 시험 입력 · 표준 입력", output)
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
        self.html = html
        for token in (PRIVATE, "91033781"):
            self.assertNotIn(token, raw + html)
        ledger = json.loads(raw)
        self.assertEqual(ledger["version"], 13)
        if "--ci-accounts" in flags:
            self.assertEqual(ledger["account_gate"]["code"], code)
            for text in (output, html):
                self.assertIn(f"종료 코드 {code}", text)
        else:
            self.assertIsNone(ledger["account_gate"])
        return ledger, output

    def test_guard_junit_compatibility_requires_one_namespace(self):
        original, _ = self.run_gate(0)
        for prop in self.suite.iter("property"):
            prop.set("name", prop.get("name").replace("hipot.", "guard."))
        legacy, _ = self.run_gate(0)
        self.assertEqual(original["account_gate"], legacy["account_gate"])
        self.assertEqual(original["accounts"], legacy["accounts"])
        self.cases[0].find("properties/property").set("name", "hipot.account")
        self.run_gate(2)

    def test_stream_matches_file_gate_and_skipped_results(self):
        for code in (0, 3):
            if code == 3:
                self.mark(0, "skipped")
            a, _ = self.run_gate(code)
            b, _ = self.run_gate(
                code,
                xml=False,
                flags=("--ci-accounts", "--junit-stdin"),
                stdin=ET.tostring(self.suite, encoding="unicode"),
            )
            for key in ("account_gate", "accounts", "history"):
                self.assertEqual(a[key], b[key])

    def test_stream_preserves_failed_account_check(self):
        self.expanded()
        self.files["account-policy.json"]["permissions"]["write"] = ["admin"]
        self.run_gate(
            1,
            xml=False,
            flags=("--ci-accounts", "--junit-stdin"),
            stdin=ET.tostring(self.suite, encoding="unicode"),
        )

    def test_stream_rejects_malformed_oversize_and_ambiguous_inputs(self):
        flags = ("--ci-accounts", "--junit-stdin")
        valid = ET.tostring(self.suite, encoding="unicode")
        for raw in ("", PRIVATE, "<testsuite/>", "x" * (4 * 1024 * 1024 + 1)):
            self.run_gate(2, xml=False, flags=flags, stdin=raw)
        self.run_gate(2, flags=flags, stdin=valid)
        self.run_gate(2, xml=False, flags=("--junit-stdin",), stdin=valid)
        self.run_gate(2, xml=False, flags=(*flags, "--apps"), stdin=valid)
        self.files["account-checks.json"] = samples("project")["account-checks.json"]
        self.run_gate(2, xml=False, flags=flags, stdin=valid)
        self.files.pop("account-checks.json")
        self.files["deployment.json"] = samples("multi")["deployment.json"]
        self.run_gate(2, xml=False, flags=flags, stdin=valid)
        self.files.pop("deployment.json")
        self.files["apps/example/account-policy.json"] = self.files["account-policy.json"]
        self.run_gate(2, xml=False, flags=flags, stdin=valid)

    def mark(self, index, marker):
        ET.SubElement(self.cases[index], marker, message=PRIVATE).text = PRIVATE
        self.suite.set({"failure": "failures", "error": "errors", "skipped": "skipped"}[marker], "1")

    def expanded(self):
        self.files["account-policy.json"]["permissions"] = {
            "invite": ["admin"],
            "write": ["member", "admin"],
        }
        for case in self.cases:
            values = {
                "invite": "allowed" if field(case, "role").get("value") == "admin" else "denied",
                "write_A": field(case, "read_A").get("value"),
                "write_B": field(case, "read_B").get("value"),
                "after_logout": "denied",
                "after_revoke": "denied",
            }
            for key, value in values.items():
                ET.SubElement(case.find("properties"), "property", name="hipot." + key, value=value)

    def test_policy_and_observations_are_independent(self):
        self.expanded()
        base, out = self.run_gate(0)
        self.assertIn("판정 가능 20/20건", out)
        self.assertEqual(base["accounts"]["rule"], "tenant.account.access")
        self.files["account-policy.json"]["permissions"]["write"] = ["admin"]
        data, _ = self.run_gate(1)
        row = data["accounts"]["records"][0]["accounts"][0]
        self.assertEqual(
            row["access"]["write_A"], dict(expected="denied", observed="allowed", status="fix")
        )
        field(self.cases[0], "write_A").set("value", "denied")
        field(self.cases[2], "write_B").set("value", "denied")
        self.run_gate(0)

    def test_invitation_denied_to_admin_needs_functional_repair(self):
        self.expanded()
        field(self.cases[1], "invite").set("value", "denied")
        self.mark(1, "failure")
        data, out = self.run_gate(1)
        self.assertEqual(data["accounts"]["status"], "restore")
        self.assertIn("팀 초대 생성 · 정상 동작을 복구하세요.", out)

    def test_unmeasured_or_unauthenticated_session_never_proves_revocation(self):
        self.expanded()
        field(self.cases[1], "read_A").set("value", "error")
        field(self.cases[2], "after_logout").set("value", "skip")
        self.mark(3, "skipped")
        data, out = self.run_gate(3)
        self.assertIn("정상 조회 대조 필요", out)
        record = data["accounts"]["records"][0]
        self.assertEqual(record["access_coverage"], dict(checked=12, required=20))
        self.assertEqual(record["accounts"][1]["access"]["after_logout"]["status"], "missing")
        self.assertEqual(record["accounts"][3]["access"], {})

    def test_login_failure_excludes_all_five_checks_for_actor(self):
        self.expanded()
        field(self.cases[0], "login").set("value", "fail")
        field(self.cases[0], "invite").set("value", "allowed")
        data, out = self.run_gate(1)
        self.assertIn("판정 가능 15/20건", out)
        self.assertEqual(data["accounts"]["records"][0]["accounts"][0]["access"], {})
        self.assertEqual(data["accounts"]["status"], "restore")

    def test_legacy_policy_cannot_silently_drop_observations(self):
        self.expanded()
        del self.files["account-policy.json"]["permissions"]
        self.assertIn("승인 기준에 없는 권한", self.run_gate(3)[1])

    def test_missing_measurements_do_not_pass_on_legacy_suite(self):
        self.files["account-policy.json"]["permissions"] = {"invite": ["admin"]}
        self.assertIn("판정 가능 0/12건", self.run_gate(3)[1])

    def test_permissions_and_access_are_closed_vocabularies(self):
        for invalid in (
            {},
            None,
            {"invite": []},
            {"write": ["member", "member"]},
            {"invite": [{}]},
            {PRIVATE: ["admin"]},
            {"write": [PRIVATE]},
        ):
            with self.subTest(policy=invalid):
                self.files["account-policy.json"]["permissions"] = invalid
                self.run_gate(2)
        self.expanded()
        for value in ("unexpected", PRIVATE):
            field(self.cases[0], "after_logout").set("value", value)
            self.run_gate(2)

    def test_expanded_json_and_xml_match(self):
        self.expanded()
        field(self.cases[3], "write_A").set("value", "unexpected")
        field(self.cases[1], "after_logout").set("value", "allowed")
        xml, _ = self.run_gate(1)
        expected = xml["accounts"]["records"][0]
        self.assertEqual(expected["areas"], dict(authentication="fix", isolation="fix"))
        data = samples("project")["account-checks.json"]
        for case, session in zip(self.cases, data["results"][0]["sessions"]):
            session["access"] = {
                key: field(case, key).get("value")
                for key in ("write_A", "write_B", "invite", "after_logout", "after_revoke")
            }
        self.files["account-checks.json"] = data
        result, _ = self.run_gate(1, xml=False)
        accounts = result["accounts"]["records"][0]["accounts"]
        for row in expected["accounts"]:
            del row["junit"]
        self.assertEqual(accounts, expected["accounts"])
        session["access"][PRIVATE] = "allowed"
        self.run_gate(2, xml=False)

    def measured(self, slot, name, **values):
        case = self.cases[slot]
        props = case.find("properties")
        props.remove(field(case, name))
        for part, value in values.items():
            ET.SubElement(props, "property", name=f"hipot.{name}_{part}", value=str(value))

    def test_json_and_junit_preserve_measurements_without_asserting_access(self):
        self.expanded()
        first = dict(response="rejected", created=1, matched=1)
        second = dict(response="accepted", created=2, matched=1)
        self.measured(0, "invite", **first)
        self.measured(1, "invite", **second)
        field(self.cases[0], "after_revoke").set("value", "skip")
        xml, out = self.run_gate(1)
        for result in (out, self.html):
            self.assertIn("거절 뒤 1건 생성", result)
            self.assertIn("승인 뒤 2건 생성", result)
            self.assertIn("기대 대상 불일치 1건", result)
            self.assertIn("가입·접근 권한 부여 여부 미확인", result)
        expected = xml["accounts"]["records"][0]
        self.assertEqual(expected["areas"], dict(authentication="missing", isolation="fix"))
        self.assertEqual(expected["invite_pair_verified"], {"A": False, "B": True})
        data = samples("project")["account-checks.json"]
        rows = data["results"][0]["sessions"]
        for i, (case, session) in enumerate(zip(self.cases, rows)):
            session["access"] = {
                k: field(case, k).get("value")
                for k in ("write_A", "write_B", "after_logout", "after_revoke")
            }
            session["access"]["invite"] = [first, second, "denied", "allowed"][i]
        self.files["account-checks.json"] = data
        checked, _ = self.run_gate(1, xml=False)
        for row in expected["accounts"]:
            del row["junit"]
        self.assertEqual(checked["accounts"]["records"][0]["accounts"], expected["accounts"])

    def test_invalid_or_overlapping_junit_measurements_stop_review(self):
        self.expanded()
        self.measured(0, "invite", response="rejected", created=0, matched=0)
        case = self.cases[0]
        for invalid in ("-1", "01", "1.0", "1000000000", PRIVATE):
            field(case, "invite_created").set("value", invalid)
            self.run_gate(2)
        field(case, "invite_created").set("value", "0")
        props = case.find("properties")
        label = ET.SubElement(props, "property", name="hipot.invite", value="denied")
        self.run_gate(2)
        props.remove(label)
        props.remove(field(case, "invite_matched"))
        self.run_gate(2)

    def test_invalid_json_counts_fields_and_unknown_responses_stop_review(self):
        self.files = samples("invite")
        access = self.files["account-checks.json"]["results"][0]["sessions"][0]["access"]
        valid = access["invite"]
        for change in (
            {"response": PRIVATE},
            {"created": False},
            {"created": 1.0},
            {"matched": -1},
            {"matched": 2},
            {"created": 1000000000},
            {"raw": PRIVATE},
        ):
            access["invite"] = dict(valid, **change)
            self.run_gate(2, xml=False)
        access.update(invite=valid, after_logout=valid)
        self.run_gate(2, xml=False)

    def test_legacy_unknown_and_form_rejection_do_not_invent_an_outcome(self):
        self.expanded()
        field(self.cases[0], "invite").set("value", "unexpected")
        self.measured(1, "invite", response="not_reached", created=0, matched=0)
        data, out = self.run_gate(1)
        self.assertIn("응답과 생성 건수 미확인", out)
        self.assertNotIn("거절 뒤", out)
        first, second = data["accounts"]["records"][0]["accounts"][:2]
        self.assertNotIn("measurement", first["access"]["invite"])
        self.assertEqual(second["access"]["invite"]["status"], "missing")
        self.assertEqual(first["access"]["invite"]["status"], "fix")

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
        ET.SubElement(self.suite.find("properties"), "property", name="hipot.password", value=PRIVATE)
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
            project=deployment["project"],
            **{k: admin[k] for k in ("app", "environment", "artifact")},
        )
        self.files["account-policy.json"].update(binding)
        for name, value in binding.items():
            field(self.suite, name).set("value", value)
        data, out = self.run_gate(0)
        self.assertEqual(data["keys"]["decision"], "block")
        self.assertIn("배포 차단", out)
        for text in (out, self.html.split("</section>")[0]):
            self.assertIn("종료 코드 0", text)
            self.assertIn("웹 키 검사 · 배포 차단", text)
            self.assertIn("계정 CI와 별도", text)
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
