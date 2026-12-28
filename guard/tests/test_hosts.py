"""Check that both clients can run the documented commands from any work folder."""

import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HostTests(unittest.TestCase):
    def test_host_metadata(self):
        codex = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        claude = json.loads((ROOT / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(codex["name"], "guard")
        for key in ("name", "version", "description"):
            self.assertEqual(codex[key], claude[key])
        lab = ROOT / "skills/lab"
        self.assertIn("disable-model-invocation: true", (lab / "SKILL.md").read_text(encoding="utf-8"))
        self.assertIn(
            "allow_implicit_invocation: false", (lab / "agents/openai.yaml").read_text(encoding="utf-8")
        )

    def test_shared_commands(self):
        with TemporaryDirectory(prefix="guard work ") as temp:
            work = Path(temp)
            inputs = work / "security-reports"
            inputs.mkdir()
            (inputs / "external.json").write_text("[]", encoding="utf-8")
            for name, count in (("lab", 1), ("review", 4)):
                doc = (ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
                commands = re.findall(r"^python3 .+$", doc, re.MULTILINE)
                self.assertEqual(len(commands), count)
                for command in commands:
                    with self.subTest(command=command):
                        parts = shlex.split(command)
                        self.assertEqual(parts[:4], ["python3", "-I", "-B", "<GUARD>/scripts/review.py"])
                        args = [
                            p.replace("<GUARD>", str(ROOT)).replace("<DATA>", str(work / "data"))
                            for p in parts[1:]
                        ]
                        output = subprocess.check_output(
                            [sys.executable, *args], cwd=work, text=True, timeout=10
                        )
                        if name == "lab":
                            self.assertIn("소속별 조회 — 재검증 통과", output)
                        elif "--demo" in args:
                            self.assertIn("검토 4건", output)
                        else:
                            self.assertIn("외부 감사 0건", output)
            for file in ("report.html", "ledger.json"):
                self.assertEqual(len(list((work / "data").glob("review-*/" + file))), 2)
