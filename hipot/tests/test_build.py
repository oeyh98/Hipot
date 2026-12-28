"""Exercise a real scan CLI in isolated, disposable, synthetic build folders."""

import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import hipot_build as build  # noqa: E402

PRIVATE = "private-identity"


class BuildTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="hipot test build ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dist = self.root / "dist"
        self.reports = self.root / "security-reports"
        self.reports.mkdir()
        self.probe = build.new_probe(2)
        self.public, self.one, self.two = [v.encode() for v in self.probe.values]
        self.receipt_file = self.reports / "build-probe.json"
        self.deployment_file = self.reports / "deployment.json"

    def write(
        self, other=b"export default 42", *, main=None, kind="chunk", tail="lazy.js", env="development"
    ):
        outputs = {
            "main": ("main.js", self.public if main is None else main),
            "extra": ("_next/assets/" + tail, other),
        }
        for path, data in outputs.values():
            p = self.dist / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        identity = dict(
            project=PRIVATE, app="customer", environment=env, build=21, source="ci", artifact=PRIVATE
        )
        receipt = self.probe.receipt(identity, self.probe.values, outputs, control="main")
        receipt["files"].reverse()
        self.receipt_file.write_text(json.dumps(receipt))
        target = dict(
            app="customer",
            environment=env,
            build=21,
            source="ci",
            artifact=PRIVATE,
            rule_version=1,
            run=self.probe.run,
            files=[dict(id="main", kind="js"), dict(id="extra", kind=kind)],
        )
        self.deployment_file.write_text(json.dumps(dict(project=PRIVATE, targets=[target])))
        return receipt

    def cli(self, *args, code=0):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "scripts/scan.py"), *args],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=10,
        )
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, code, text)
        for value in (
            PRIVATE,
            "HIPOT_PROBE_",
            self.probe.run[6:],
            "lazy.js",
            "main.js",
            str(self.root),
            "Traceback",
        ):
            self.assertNotIn(value, text)
        if "--json" in args:
            report = json.loads(text)
            self.assertIs(report["synthetic"], True)
            self.assertEqual(report["exit_code"], code)
            self.assertEqual(
                report["hipot_version"], json.loads((ROOT / "plugin.json").read_text())["version"]
            )
            return report
        return text

    def test_build_inputs_unique_and_receipt_rejects_missing_or_swapped_slots(self):
        self.assertNotEqual(build.new_probe(2).values, self.probe.values)
        self.assertEqual(len(set(self.probe.values)), 3)
        for invalid in (True, -1, 0, 33, "1"):
            with self.assertRaises(ValueError):
                build.new_probe(invalid)
        for observed in (self.probe.values[:1], self.probe.values[::-1], (PRIVATE,) * 3):
            with self.assertRaises(ValueError):
                self.probe.receipt({}, observed, {}, control="main")

    def test_public_only_clear_in_preview_environment(self):
        self.write(env="preview")
        result = self.cli("--build", "--json")
        self.assertEqual(result["decision"], "clear")
        self.assertEqual(result["server"], [])
        self.assertEqual(result["checked"], 2)
        self.assertTrue(result["files"][0]["public"])
        self.assertFalse(result["files"][1]["public"])
        self.assertEqual(set(self.reports.iterdir()), {self.receipt_file, self.deployment_file})
        self.assertFalse(any(v in self.receipt_file.read_text() for v in self.probe.values))

    def test_map_matches_by_id_not_order_and_deduplicates_slots(self):
        self.write(
            self.two + self.one + self.one, kind="map", tail="lazy.js.map", main=self.public + self.two
        )
        result = self.cli("--build", "--json", code=1)
        self.assertEqual(result["server"], [1, 2])
        self.assertEqual(result["files"][0]["server"], [2])
        self.assertEqual(result["files"][1]["server"], [1, 2])
        text = self.cli("--build", code=1)
        self.assertIn("파일 2번 · 소스맵", text)
        self.assertIn("차단 권고", text)

    def test_preview_validates_only_records(self):
        self.write(self.one)
        self.dist.rename(self.root / "moved")
        data = self.cli("--build", "--preview", "--json")
        self.assertEqual(data["decision"], "preview")
        self.assertIsNone(data["server"])
        self.assertEqual(data["checked"], 0)
        self.assertTrue(all(row["server"] is None for row in data["files"]))
        missing = self.cli("--build", "--json", code=2)
        self.assertIn("dist", missing["gaps"])
        self.assertIsNone(missing["server"])

    def test_wrong_control_file_is_not_success(self):
        self.write(self.public, main=b"no control")
        self.assertIn("control", self.cli("--build", "--json", code=2)["gaps"])

    def test_positive_survives_missing_control_or_missing_file(self):
        self.write(self.one)
        (self.dist / "main.js").rename(self.root / "moved")
        result = self.cli("--build", "--json", code=2)
        self.assertEqual(result["decision"], "block")
        self.assertEqual(result["server"], [1])
        self.assertEqual(result["gaps"], {"control": 1, "unreadable": 1})
        self.assertIn("차단 권고", self.cli("--build", code=2))

    def test_unknown_stale_or_incomplete_marker_never_clears(self):
        for marker in (
            build.new_probe(2).values[2].encode(),
            self.one.replace(b"_01_END", b"_32_END"),
            self.one[:-3],
        ):
            self.write(marker + self.two)
            result = build.check(self.root)
            self.assertEqual(result["decision"], "block")
            self.assertEqual(result["server"], [2])
            self.assertEqual(result["gaps"], {"marker": 1})
            self.assertEqual(result["checked"], 1)
            self.write(marker)
            self.assertEqual(build.check(self.root)["decision"], "hold")

    def test_changed_file_not_attributed_to_original_artifact(self):
        self.write()
        (self.dist / "_next/assets/lazy.js").write_bytes(self.one)
        result = self.cli("--build", "--json", code=2)
        self.assertEqual(result["decision"], "hold")
        self.assertEqual(result["gaps"], {"changed": 1})
        self.assertIsNone(result["files"][1]["server"])

    def test_extra_names_never_opened_and_valid_exposure_retained(self):
        self.write(self.one)
        (self.dist / "_next/assets" / PRIVATE).write_bytes(self.two)
        (self.dist / "unlisted").mkdir()
        original = os.open

        def guarded(name, *args, **kwargs):
            self.assertNotIn(Path(name).name, (PRIVATE, "unlisted"))
            return original(name, *args, **kwargs)

        with patch("os.open", side_effect=guarded):
            result = build.check(self.root)
        self.assertEqual(result["server"], [1])
        self.assertEqual(result["decision"], "block")
        self.assertIn("extra", result["gaps"])

    def test_links_in_parent_directory_files_and_receipt_are_rejected(self):
        self.write(self.one)
        moved = self.root / "elsewhere"
        (self.dist / "_next").rename(moved)
        (self.dist / "_next").symlink_to(moved, target_is_directory=True)
        os.link(self.dist / "main.js", self.root / "alias")
        data = self.cli("--build", "--json", code=2)
        self.assertIn("dist", data["gaps"])
        self.assertIn("unreadable", data["gaps"])
        self.assertIsNone(data["server"])
        self.receipt_file.rename(self.root / "copy")
        self.receipt_file.symlink_to(self.root / "copy")
        self.assertEqual(self.cli("--build", "--json", code=2)["gaps"], {"input": 1})

    def test_gzip_only_exposure_and_limits(self):
        self.write(gzip.compress(b" " * 10000 + self.two), kind="compressed", tail="bundle.js.gz")
        data = self.cli("--build", "--json", code=1)
        self.assertEqual(data["server"], [2])
        for limit in ("MAX_FILE", "MAX_TOTAL"):
            with patch.object(build, limit, 500):
                result = build.check(self.root)
                self.assertIn("unreadable", result["gaps"])
                self.assertEqual(result["decision"], "hold")

    def test_malformed_unsupported_and_binary_files_are_not_checked(self):
        for raw, kind, tail in [
            (b"\x1f\x8b", "compressed", "a.js.gz"),
            (self.one, "compressed", "a.br"),
            (b"raw\0", "js", "a.js"),
            (b"\xff", "js", "a.js"),
            (b"raw", "other", "a.txt"),
        ]:
            self.write(raw, kind=kind, tail=tail)
            result = build.check(self.root)
            self.assertIn("format", result["gaps"])
            self.assertEqual(result["decision"], "hold")
            self.assertIsNone(result["files"][1]["server"])

    def test_wrong_run_target_or_origin_stops_before_dist(self):
        receipt = self.write(self.one)
        for key, value in dict(
            project="other",
            app="admin",
            environment="preview",
            build=22,
            source="other",
            run=build.new_probe(1).run,
            artifact="old",
            control="missing",
        ).items():
            self.receipt_file.write_text(json.dumps(dict(receipt, **{key: value})))
            with self.subTest(key=key), patch.object(build, "inspect", side_effect=AssertionError):
                result = build.check(self.root)
                self.assertEqual(result["gaps"], {"binding": 1})
                self.assertEqual(result["files"], [])
        self.write(env="production")
        self.assertEqual(self.cli("--build", "--json", code=2)["gaps"], {"binding": 1})

    def test_reject_arbitrary_paths_and_ambiguous_mappings(self):
        for path in (
            "../outside.js",
            "/abs",
            "a//file",
            "dir/./foo",
            "a\\b",
            "main.js",
            "MAIN.js",
            "main.js/foo",
            "a/\n",
        ):
            receipt = self.write()
            receipt["files"][0]["path"] = path
            self.receipt_file.write_text(json.dumps(receipt))
            with patch.object(build, "inspect", side_effect=AssertionError):
                self.assertEqual(build.check(self.root)["exit_code"], 2)
        for key, value in (("id", "main"), ("sha256", PRIVATE), ("id", "unknown")):
            receipt = self.write()
            receipt["files"][0][key] = value
            self.receipt_file.write_text(json.dumps(receipt))
            self.assertEqual(build.check(self.root)["decision"], "hold")

    def test_invalid_receipt_is_not_echoed_or_treated_as_coverage(self):
        receipt = self.write()
        for value in [
            dict(receipt, slots=True),
            dict(receipt, build=True),
            dict(receipt, rule_version=True),
            dict(receipt, secret=PRIVATE),
            dict(receipt, files=[]),
            [],
        ]:
            self.receipt_file.write_text(json.dumps(value))
            self.assertEqual(build.check(self.root)["exit_code"], 2)
        self.receipt_file.write_text('{"x":1,"x":2}')
        self.assertIn("input", self.cli("--build", "--json", code=2)["gaps"])

    def test_demo_cannot_consume_real_project_or_generate_reports(self):
        self.deployment_file.write_text(PRIVATE)
        data = self.cli("--demo-build", "--json", code=1)
        self.assertEqual(data["mode"], "build-demo")
        self.assertEqual(data["checked"], 3)
        self.assertEqual([row["server"] for row in data["files"]], [[], [], [1]])
        self.assertEqual(list(self.reports.iterdir()), [self.deployment_file])
        self.assertFalse(self.dist.exists())
        self.cli("--build", "--locations", code=2)
        self.cli("--demo-build", "--preview", code=2)
