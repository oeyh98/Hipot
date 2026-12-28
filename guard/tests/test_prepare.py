"""Preparation reads only explicit inventories in isolated, synthetic projects."""

from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_prepare as prep  # noqa: E402
import initialize  # noqa: E402

PRIVATE = "private-setup-alias"


def target(app="customer", **used):
    features = {key: "unused" for key in initialize.FEATURES}
    features.update(used)
    return dict(
        app=app,
        environment="staging",
        build=42,
        artifact=PRIVATE,
        features=features,
        exclusions={
            key: dict(reason="absent", evidence=PRIVATE)
            for key in features
            if features[key] == "unused"
        },
    )


class PrepareTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="Guard 예시 ")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.base = self.work / "security-reports"

    def put(self, path, data=b"not a report"):
        file = self.base / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return file

    def setup_files(self, *targets):
        files, _ = initialize.prepare(dict(project=PRIVATE, targets=list(targets)))
        for name, body in files.items():
            self.put(name, body.encode())

    def cli(self, *args, code=1):
        p = subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "scripts/initialize.py", *args],
            cwd=self.work,
            input="",
            capture_output=True,
            text=True,
            timeout=10,
        )
        out = p.stdout + p.stderr
        self.assertEqual(p.returncode, code, out)
        for marker in (PRIVATE, str(self.work), "Traceback", "not a report"):
            self.assertNotIn(marker, out)
        return out

    def result(self, code=1):
        data = json.loads(self.cli("--check-inputs", "--json", code=code))
        self.assertEqual(data["exit_code"], code)
        self.assertFalse(data["evidence_reviewed"])
        return data

    def test_missing_and_existing_empty_directory_have_different_guidance(self):
        self.assertIn("init 미리보기", self.result()["next_action"])
        self.assertFalse(self.base.exists())
        self.base.mkdir()
        action = self.result()["next_action"]
        self.assertIn("project-scope.json", action)
        self.assertNotIn("init 미리보기", action)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_incompatible_flags_never_interview_or_create(self):
        for flags in (("--json",), ("--check-inputs", "--preview"), ("--check-inputs", "--stdin")):
            self.cli(*flags, code=2)
        self.assertFalse(self.base.exists())

    def test_generated_web_deployment_precedes_feature_pairs(self):
        self.setup_files(target(web="used", documents="used", accounts="used"))
        out = self.cli("--check-inputs")
        self.assertEqual(out.count("다음 행동 ·"), 1)
        for value in ("고객용 웹", "스테이징", "빌드 42", "files", "rule_version", "source", "run"):
            self.assertIn(value, out.splitlines()[1])
        for value in (
            "coverage.json",
            "account-junit.xml",
            "document-policy.json",
            "key-policy.json",
        ):
            self.assertIn(value, out)
        result = self.result()
        self.assertEqual(result["web_targets"], 1)
        self.assertNotIn("key-policy.json", str(result["issues"]))

    def test_unknown_and_unjustified_unused_remain_separate(self):
        self.setup_files(
            dict(
                app=PRIVATE,
                environment="preview",
                build=1,
                artifact=PRIVATE,
                features={"web": "unknown", "accounts": "unused"},
            )
        )
        data = self.result()
        self.assertEqual([x["kind"] for x in data["issues"]], ["exclusion", "unknown"])
        self.assertNotIn("account-policy.json", str(data))

    def test_grouping_manual_and_optional_checks(self):
        self.setup_files(
            target(
                input="used",
                files="used",
                integration="used",
                ai="used",
                metered="used",
                pdf="used",
            )
        )
        out = self.cli("--check-inputs")
        for group in ("sharing", "operations", "ai"):
            for kind in ("policy", "checks"):
                self.assertEqual(out.count(f"{group}-{kind}.json"), 1)
        self.assertNotIn("metered-policy", out)
        self.assertNotIn("alerts-policy", out)
        self.assertIn("예산 경보", out)
        self.put("alerts-checks.json")
        self.assertIn("alerts-policy.json", self.cli("--check-inputs"))

    def test_nonweb_account_either_format_conflict_and_no_result_claim(self):
        self.setup_files(target(accounts="used"))
        self.put("account-junit.xml")
        self.assertEqual([x["kind"] for x in self.result()["issues"]], ["policy"])
        self.put("account-policy.json")
        self.assertEqual(self.result(0)["issues"], [])
        out = self.cli("--check-inputs", code=0)
        self.assertIn("증빙 내용 미검토", out)
        self.assertNotIn("기준 충족", out)
        self.assertNotIn("deployment.json", out)
        self.put("account-checks.json")
        self.assertEqual([x["kind"] for x in self.result()["issues"]], ["duplicate"])

    def test_single_mismatched_inventory_does_not_inherit_evidence(self):
        self.setup_files(target(web="used", ai="used"))
        data = json.loads((self.base / prep.DEPLOY).read_bytes())
        data["targets"][0]["artifact"] = "another"
        self.put(prep.DEPLOY, data)
        result = self.result()
        self.assertEqual(result["issues"][0]["kind"], "binding")
        self.assertNotIn("ai-checks.json", str(result))

    def test_unused_declarations_and_named_records_require_review(self):
        self.setup_files(target())
        for group in ("account", "document", "operations"):
            self.put(f"{group}-policy.json")
            self.put(f"{group}-checks.json")
        issues = self.result()["issues"]
        self.assertEqual(len(issues), 3)
        self.assertTrue(all(i["kind"] == "binding" and "미사용" in i["action"] for i in issues))

    def test_top_level_profile_can_match_second_web_target(self):
        self.setup_files(target("admin", web="used"))
        fields = dict(
            environment="staging",
            build=42,
            artifact=PRIVATE,
            source="ci",
            run="test",
            rule_version=1,
            files=[dict(id="app", kind="js")],
        )
        targets = [dict(app=app, **fields) for app in ("customer", "admin")]
        self.put(prep.DEPLOY, dict(project=PRIVATE, targets=targets))
        self.put("coverage.json")
        report = self.result(0)
        self.assertFalse(report["multi"])
        self.assertIn("대상 2번 관리자 웹", str(report["notes"]))
        self.assertNotIn("review apps", report["next_action"])

    def test_multi_join_by_identity_not_number_and_mismatched_build(self):
        shutil.copytree(ROOT / "examples/multi", self.base)
        result = self.result()
        self.assertEqual(result["web_targets"], 4)
        self.assertTrue(result["multi"])
        self.assertIn("apps/30/", result["next_action"])
        self.assertIn("빌드 42", result["next_action"])
        self.assertEqual(str(result["issues"]).count("대상 3번"), 1)
        self.assertIn("대상 4번", str(result["issues"]))
        self.assertIn("apps/10/", str(result["notes"]))
        docs = [x["where"] for x in result["issues"] if "document-policy.json" in x["action"]]
        self.assertEqual(docs, ["apps/20/"])

    def test_duplicate_and_mixed_layout(self):
        self.setup_files(target(web="used"), target("admin", web="used"))
        self.put(
            "apps/8/project-scope.json", (self.base / "apps/2/project-scope.json").read_bytes()
        )
        self.assertIn("중복 기능 목록", self.result()["next_action"])
        self.put("account-policy.json")
        self.assertIn("최상위 기능 자료", self.result()["next_action"])

    def test_multi_missing_folders_and_empty_scope(self):
        self.setup_files(target(web="used"), target("admin", web="used"))
        (self.base / "apps").rename(self.work / "old")
        self.assertIn("apps/번호/", self.result()["next_action"])
        (self.base / "apps/7").mkdir(parents=True)
        self.assertIn("apps/7/", self.result()["next_action"])

    def test_unusable_app_does_not_hide_neighbor(self):
        self.setup_files(target(web="used"), target("admin", web="used", documents="used"))
        self.put("apps/1/project-scope.json", b"null")
        result = self.result(2)
        self.assertIn("apps/1/", result["next_action"])
        self.assertTrue(
            any(
                x["where"] == "apps/2/" and "document-checks" in x["action"]
                for x in result["issues"]
            )
        )

    def test_scope_and_deployment_are_the_only_files_read(self):
        self.setup_files(target(web="used", accounts="used"), target("admin", web="used"))
        for path in (
            "apps/1/account-checks.json",
            "apps/1/account-policy.json",
            "coverage.json",
            "key-policy.json",
            "external.json",
        ):
            self.put(path, b"\xffnot a report")
        before = {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        opened = []
        original = os.open

        def observe(name, flags, *args, **kwargs):
            if not flags & os.O_DIRECTORY:
                opened.append(name)
            return original(name, flags, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=observe),
            patch.object(subprocess, "run", side_effect=AssertionError),
            patch("socket.socket", side_effect=AssertionError),
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(prep.check_inputs(self.base), 1)
        self.assertCountEqual(opened, ["deployment.json", prep.FILENAME, prep.FILENAME])
        self.assertNotIn(PRIVATE, output.getvalue())
        self.assertEqual(before, {p: p.read_bytes() for p in self.base.rglob("*") if p.is_file()})

    def test_links_and_special_files_cannot_satisfy_a_requirement(self):
        self.setup_files(target(accounts="used"))
        other = self.work / PRIVATE
        other.write_text(PRIVATE)
        (self.base / "account-policy.json").symlink_to(other)
        os.link(other, self.base / "account-checks.json")
        os.mkfifo(self.base / "coverage.json")
        self.put("key-policy.json", b"")
        data = self.result(2)
        self.assertEqual(sum(i["kind"] == "invalid" for i in data["issues"]), 4)

    def test_do_not_follow_folder_links(self):
        outside = self.work / PRIVATE
        outside.mkdir()
        self.base.symlink_to(outside, target_is_directory=True)
        self.result(2)
        self.base.rename(self.work / "link")
        self.setup_files(target(web="used"))
        (self.base / "apps").symlink_to(outside, target_is_directory=True)
        self.result(2)

    def test_invalid_json_and_unknown_folder_hide_untrusted_data(self):
        self.setup_files(target(web="used"), target("admin", web="used"))
        self.put("apps/1/project-scope.json", b'{"project":1,"project":2}')
        self.result(2)
        self.put("apps/" + PRIVATE + "/project-scope.json")
        self.result(2)

    def test_app_count_and_total_budget_are_enforced_independently(self):
        self.setup_files(target(web="used"), target("admin", web="used"))
        for key in ("MAX_TOTAL", "MAX_APPS"):
            with patch.object(prep, key, 1), redirect_stdout(StringIO()) as output:
                self.assertEqual(prep.check_inputs(self.base), 2)
            self.assertIn("한도", output.getvalue())
            self.assertNotIn(PRIVATE, output.getvalue())

    def test_screen_limit_does_not_truncate_machine_output(self):
        self.setup_files(*(target(f"app{i}", web="used", ai="used") for i in range(25)))
        self.assertIn("--check-inputs --json", self.cli("--check-inputs"))
        data = self.result()
        self.assertEqual(len(data["observed"]), 26)
        self.assertGreater(len(data["issues"]), prep.LIMIT)
        self.assertIn("apps/25/", str(data["issues"]))
