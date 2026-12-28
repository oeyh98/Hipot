"""Exercise hipot setup as a user would, then pass the new directory to review."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
MARKER = "SYNTHETIC-PRIVATE-INIT"
TARGET = {"app": "customer", "environment": "staging", "build": 42, "artifact": MARKER}


class InitTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="hipot initial setup ")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.folder = self.work / "security-reports"

    def cli(self, *flags, data="", status=0, script="initialize.py"):
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "scripts" / script), *flags],
            input=data,
            text=True,
            cwd=self.work,
            capture_output=True,
            timeout=10,
        )
        output = result.stdout + result.stderr
        self.assertNotIn(MARKER, output)
        self.assertNotIn("Traceback", output)
        self.assertEqual(result.returncode, status, output)
        return output

    def initialize(self, *targets, **kwargs):
        return self.cli("--stdin", data=json.dumps({"project": MARKER, "targets": targets}), **kwargs)

    def read(self, name):
        return json.loads((self.folder / name).read_text(encoding="utf-8"))

    def review(self):
        target = self.work / "results"
        self.cli("--save-to", str(target), script="review.py")
        (saved,) = target.iterdir()
        for path in saved.iterdir():
            self.assertNotIn(MARKER, path.read_text(encoding="utf-8"))
        return json.loads((saved / "ledger.json").read_text(encoding="utf-8"))

    def test_minimal_unknown_inventory_is_reviewable_and_has_no_evidence(self):
        self.initialize(TARGET)
        self.assertEqual({p.name for p in self.folder.iterdir()}, {".gitignore", "project-scope.json"})
        inventory = self.read("project-scope.json")
        self.assertEqual(inventory["project"], MARKER)
        self.assertEqual(len(inventory["features"]), 9)
        self.assertEqual(set(inventory["features"].values()), {"unknown"})
        result = self.review()
        self.assertEqual(result["project"]["counts"]["unknown"], 12)
        self.assertIsNone(result["scope"])
        self.assertIsNone(result["keys"])

    def test_terminal_questions_and_unsubstantiated_exclusions(self):
        answers = [
            MARKER,
            "admin",
            "preview",
            "42",
            MARKER,
            "예",
            "y",
            "",
            "n",
            "사용",
            "",
            "",
            "미사용",
            "",
            "",
        ]
        out = self.cli(data="\n".join(answers) + "\n")
        self.assertIn("미사용 사유와 근거 필요 · 공개 입력, AI", out)
        self.assertIn("account-policy.json", out)
        self.assertIn("sharing-policy.json", out)
        self.assertNotIn("ai-policy.json", out)
        self.assertIn("deployment.json 보완 · files, rule_version, source, run", out)
        self.assertEqual(self.read("deployment.json")["targets"][0]["files"], [])
        self.assertEqual(self.read("project-scope.json")["features"]["documents"], "unknown")
        result = self.review()
        self.assertEqual(result["scope"]["state"], "partial")
        self.assertEqual(result["scope"]["checked"], 0)
        self.assertEqual(result["project"]["counts"]["verified"], 0)
        self.assertEqual(result["project"]["areas"]["11"]["status"], "unknown")
        self.assertIsNone(result["accounts"])

    def test_terminal_can_prepare_two_apps_and_cancel_without_partial_files(self):
        first = [MARKER, "customer", "production", "1", MARKER, "y", *([""] * 8), "y"]
        self.cli(data="\n".join(first) + "\n", status=2)
        self.assertEqual(list(self.work.iterdir()), [])
        second = ["admin", "production", "2", MARKER, "y", "y", *([""] * 7), "n"]
        self.cli(data="\n".join(first + second) + "\n")
        self.assertEqual(self.read("apps/1/project-scope.json")["features"]["accounts"], "unknown")
        self.assertEqual(self.read("apps/2/project-scope.json")["features"]["accounts"], "used")
        self.assertEqual(self.review()["apps"]["matched"], 2)

    def test_preview_and_invalid_json_do_not_write(self):
        src = json.dumps({"project": MARKER, "targets": [TARGET]})
        out = self.cli("--stdin", "--preview", data=src)
        self.assertIn("미리보기", out)
        self.assertIn("project-scope.json", out)
        self.assertNotIn("초기 설정 완료", out)
        for raw in (
            "",
            "null",
            "[]",
            src.replace('"build":', '"build": 1, "build":'),
            " " * (4 * 1024 * 1024 + 1),
        ):
            self.cli("--stdin", data=raw, status=2)
        self.assertEqual(list(self.work.iterdir()), [])

    def test_bad_later_target_does_not_create_any_files(self):
        self.initialize(status=2)
        for changes in (
            {"environment": "staging"},
            {"environment": MARKER},
            {"build": True},
            {"build": 0},
            {"build": 1000000000},
            {"app": "../outside"},
            {"artifact": None},
            {"features": {"web": "unused"}},
            {"features": {"accounts": "pass"}},
            {"features": {"secret": MARKER}},
            {"exclusions": {"ai": {}}},
            {"files": [{"id": MARKER, "kind": "js", "refs": [MARKER]}]},
            {"web": {"history": []}},
            {"password": MARKER},
            {"checks": {"active": "pass"}},
        ):
            with self.subTest(changes=list(changes)):
                second = dict(TARGET, environment="production")
                second.update(changes)
                self.initialize(TARGET, second, status=2)
                self.assertEqual(list(self.work.iterdir()), [])

    def test_two_environments_keep_separate_inventories_and_only_explicit_proof(self):
        first = dict(
            TARGET,
            features={"web": "used", "accounts": "used", "ai": "unused"},
            exclusions={"ai": {"reason": "disabled", "evidence": MARKER}},
        )
        second = dict(TARGET, environment="preview", features={"documents": "used"})
        self.initialize(first, second)
        expected = {
            "deployment.json",
            ".gitignore",
            "apps/1/project-scope.json",
            "apps/2/project-scope.json",
        }
        self.assertEqual(
            {p.relative_to(self.folder).as_posix() for p in self.folder.rglob("*") if p.is_file()},
            expected,
        )
        for target in self.read("deployment.json")["targets"]:
            self.assertNotIn("features", target)
            self.assertNotIn("exclusions", target)
            self.assertEqual(target["files"], [])
        self.assertEqual(self.read("apps/2/project-scope.json")["features"]["accounts"], "unknown")
        result = self.review()
        apps = result["apps"]
        self.assertEqual((apps["status"], apps["matched"], apps["checked"]), ("review", 2, 0))
        self.assertEqual(apps["targets"][0]["project"]["areas"]["11"]["status"], "excluded")
        self.assertEqual(apps["targets"][1]["project"]["areas"]["11"]["status"], "unknown")
        for item in apps["targets"]:
            self.assertEqual(item["web"], "missing")
            self.assertEqual(item["reports"], {})

    def test_import_existing_inventory_and_connect_later_evidence(self):
        src = ROOT / "examples/multi"
        original = (src / "deployment.json").read_text(encoding="utf-8")
        self.cli("--stdin", data=original)
        self.assertEqual(self.read("deployment.json"), json.loads(original))
        self.assertEqual(self.read("apps/4/project-scope.json")["app"], "widget")
        for name in ("coverage.json", "key-policy.json"):
            (self.folder / name).write_bytes((src / name).read_bytes())
        result = self.review()
        self.assertEqual(result["apps"]["matched"], 4)
        self.assertEqual(result["apps"]["status"], "block")
        self.assertEqual(result["keys"]["targets"], ["clear", "block", "hold", "hold"])

    def test_generated_files_are_local_and_private(self):
        self.initialize(TARGET, dict(TARGET, app="admin"))
        self.assertEqual((self.folder / ".gitignore").read_text(encoding="utf-8"), "*\n")
        if os.name == "posix":
            for item in (self.folder, *self.folder.rglob("*")):
                self.assertEqual(item.stat().st_mode & 0o077, 0)

    def test_existing_empty_folder_and_prior_evidence_are_preserved(self):
        self.folder.mkdir()
        preview = self.cli(
            "--stdin", "--preview", data=json.dumps({"project": MARKER, "targets": [TARGET]})
        )
        self.assertIn("새로 만들 수 없습니다", preview)
        self.initialize(TARGET, status=2)
        self.assertEqual(list(self.folder.iterdir()), [])
        original = self.folder / "project-scope.json"
        original.write_text(MARKER, encoding="utf-8")
        out = self.initialize(TARGET, status=2)
        self.assertIn("덮어쓰지 않습니다", out)
        self.assertEqual(original.read_text(encoding="utf-8"), MARKER)
        self.assertEqual(list(self.folder.iterdir()), [original])

    def test_non_web_target_and_invalid_interactive_alias(self):
        self.cli(data=MARKER + "@example.invalid\n", status=2)
        self.assertFalse(self.folder.exists())
        self.initialize(dict(TARGET, features={"web": "unused", "accounts": "used"}))
        self.assertFalse((self.folder / "deployment.json").exists())
        result = self.review()
        self.assertEqual(result["project"]["areas"]["02"]["status"], "unknown")
        self.assertIsNone(result["scope"])

    def test_existing_file_and_symlinks_are_never_followed(self):
        self.folder.write_text(MARKER, encoding="utf-8")
        self.initialize(TARGET, status=2)
        self.assertEqual(self.folder.read_text(encoding="utf-8"), MARKER)
        outside = self.work / "outside"
        for number in (1, 2):
            self.work = self.work / str(number)
            self.work.mkdir()
            self.folder = self.work / "security-reports"
            if number == 2:
                outside.mkdir()
            self.folder.symlink_to(outside, target_is_directory=True)
            self.initialize(TARGET, status=2)
            self.assertTrue(self.folder.is_symlink())
            self.assertEqual(outside.exists(), number == 2)
            if outside.exists():
                self.assertEqual(list(outside.iterdir()), [])
