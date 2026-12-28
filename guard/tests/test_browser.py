"""The browser record must remain scoped to the synthetic build. No browser required here."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_browser as browser  # noqa: E402
import guard_build as build  # noqa: E402

PRIVATE = "private-browser-test"


def phase(event, values):
    return {
        key: dict(slots=list(values), unknown=False)
        for key in ("ssr", "initial", "api", "local", "session", "cache", event)
    }


class BrowserTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="guard browser ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.inputs = self.root / "security-reports"
        self.inputs.mkdir()
        self.dist = self.root / "dist"
        self.dist.mkdir()
        self.record = self.inputs / "browser-probe.json"
        self.probe = build.new_probe(2)
        self.fixture()

    def fixture(self, *, leak=False):
        p = self.probe
        js = (p.values[0] + (p.values[2] if leak else "")).encode()
        (self.dist / "widget.js").write_bytes(js)
        target = dict(app="widget", environment="preview", source="fixture", artifact=PRIVATE, build=1)
        item = dict(target, run=p.run, rule_version=1, files=[dict(id="widget", kind="js")])
        (self.inputs / "deployment.json").write_text(json.dumps(dict(project="toy", targets=[item])))
        info = p.receipt(
            dict(target, project="toy"), p.values, {"widget": ("widget.js", js)}, control="widget"
        )
        raw = json.dumps(info).encode()
        (self.inputs / "build-probe.json").write_bytes(raw)
        self.data = dict(
            version=1,
            build_sha256=sha256(raw).hexdigest(),
            observed=dict(success=phase("analytics", []), failure=phase("errors", [])),
            controls=dict(success=phase("analytics", [0]), failure=phase("errors", [0])),
        )
        self.save()

    def save(self):
        self.record.write_text(json.dumps(self.data))

    def cli(self, *args, code=0):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "scripts/scan.py", "--browser", *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, code, proc.stderr)
        text = proc.stdout + proc.stderr
        for value in (
            PRIVATE,
            self.probe.run[6:],
            str(self.root),
            "widget.js",
            "GUARD_PROBE_",
            self.data["build_sha256"],
            "Traceback",
        ):
            self.assertNotIn(value, text)
        return json.loads(text) if "--json" in args else text

    def test_valid_both_phases_and_separate_web_storage_controls(self):
        self.data["observed"]["success"]["api"]["slots"] = [0]
        self.save()
        data = self.cli("--json")
        self.assertEqual(data["checked"], 7)
        self.assertEqual(data["decision"], "clear")
        self.assertEqual(data["surfaces"]["errors"]["phases"], {"failure": []})
        self.assertEqual(data["surfaces"]["analytics"]["phases"], {"success": []})
        self.assertEqual(data["surfaces"]["storage"]["phases"], {"success": [], "failure": []})
        self.assertEqual(data["gaps"], [])

    def test_every_surface_attributes_server_slots_to_the_observed_phase(self):
        for phase_name, readings in self.data["observed"].items():
            for field, reading in readings.items():
                with self.subTest(field=field, phase=phase_name):
                    reading["slots"] = [0, 1, 2]
                    self.save()
                    result = browser.check(self.root)
                    self.assertEqual(result["decision"], "block")
                    self.assertEqual(result["exit_code"], 1)
                    surface = "storage" if field in ("local", "session") else field
                    row = result["surfaces"][surface]
                    self.assertEqual(row["server"], [1, 2])
                    self.assertEqual(row["phases"][phase_name], [1, 2])
                    self.assertEqual(result["build"]["decision"], "clear")
                    reading["slots"] = []

    def test_missing_cache_and_session_exposure_remain_independent(self):
        del self.data["observed"]["success"]["cache"]
        self.data["observed"]["failure"]["session"]["slots"] = [1]
        self.save()
        self.assertIn("503 오류 · 서버용 표식 1번", self.cli(code=2))
        data = self.cli("--json", code=2)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["checked"], 6)
        self.assertFalse(data["surfaces"]["cache"]["complete"])
        self.assertIsNone(data["surfaces"]["cache"]["phases"]["success"])

    def test_failed_control_invalidates_only_affected_coverage(self):
        self.data["controls"]["success"]["session"]["slots"] = []
        self.save()
        data = self.cli("--json", code=2)
        self.assertFalse(data["surfaces"]["storage"]["complete"])
        self.assertEqual(data["checked"], 6)
        self.assertEqual(data["decision"], "hold")

    def test_incomplete_phase_keeps_other_path_findings(self):
        self.data["observed"]["failure"] = None
        self.data["observed"]["success"]["analytics"]["slots"] = [1]
        self.save()
        data = self.cli("--json", code=2)
        self.assertIn("phase", data["gaps"])
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["surfaces"]["analytics"]["server"], [1])
        self.assertEqual(data["checked"], 1)

    def test_unknown_and_current_marks_can_coexist(self):
        self.data["observed"]["failure"]["api"] = dict(slots=[1], unknown=True)
        self.save()
        data = self.cli("--json", code=2)
        self.assertIn("marker", data["gaps"])
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["checked"], 6)

    def test_stale_or_changed_artifact_measurement_cannot_be_reused(self):
        self.data["observed"]["success"]["local"]["slots"] = [2]
        self.save()
        proof = self.inputs / "build-probe.json"
        raw = proof.read_bytes()
        proof.write_bytes(raw + b"\n")
        self.assertEqual(self.cli("--json", code=2)["surfaces"], {})
        proof.write_bytes(raw)
        (self.dist / "widget.js").write_bytes(b"newer")
        data = self.cli("--json", code=2)
        self.assertEqual(data["surfaces"], {})
        self.assertEqual(data["decision"], "hold")
        self.assertIn("binding", data["gaps"])

    def test_missing_browser_does_not_cancel_build_block(self):
        self.fixture(leak=True)
        self.record.rename(self.root / "not-submitted")
        data = self.cli("--json", code=2)
        self.assertEqual(data["decision"], "block")
        self.assertEqual(data["build"]["server"], [2])
        self.assertEqual(data["surfaces"], {})

    def test_preview_only_validates_inputs(self):
        self.data["observed"]["failure"]["errors"]["slots"] = [1]
        self.save()
        self.dist.rename(self.root / "elsewhere")
        data = self.cli("--preview", "--json")
        self.assertEqual(data["decision"], "preview")
        self.assertFalse(data["surfaces"])
        self.assertEqual(data["build"]["checked"], 0)
        self.cli("--locations", code=2)

    def test_links_unknown_fields_and_invalid_slots_rejected(self):
        for values in [[-1], [3], [True], [1, 1], [2, 1], [PRIVATE], None]:
            self.data["observed"]["success"]["api"]["slots"] = values
            self.save()
            self.assertEqual(browser.check(self.root)["gaps"], ["record"])
        self.fixture()
        self.data["observed"]["success"]["raw"] = PRIVATE
        self.save()
        self.assertEqual(self.cli("--json", code=2)["gaps"], ["record"])
        self.fixture()
        self.record.rename(self.root / "external")
        self.record.symlink_to(self.root / "external")
        self.assertIn("record", self.cli("--json", code=2)["gaps"])

    def test_demo_launch_error_withholds_browser_coverage_and_output(self):
        with patch.object(browser, "launch_demo", side_effect=subprocess.TimeoutExpired(PRIVATE, 55)):
            data = browser.demo()
        self.assertIn("runtime", data["gaps"])
        self.assertEqual(data["decision"], "hold")
        self.assertEqual(data["checked"], 0)
        self.assertNotIn(PRIVATE, json.dumps(data) + "\n".join(browser.summary(data)))
