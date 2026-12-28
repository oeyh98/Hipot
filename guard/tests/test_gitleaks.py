"""Only synthetic redacted Gitleaks input. No scanner, network, or credentials required."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from test_features import PRIVATE, ROOT, samples

TARGET = ("demo-fix", "customer", "production", "42", "demo-web-42")
CI = ("--ci", "demo-ci", "ci-42", "1")
HIT = {
    "RuleID": PRIVATE,
    "Secret": "REDACTED",
    "File": "../" + PRIVATE,
    "Match": PRIVATE,
    "Description": PRIVATE,
    "StartLine": 91033781,
    "Fingerprint": PRIVATE,
    "Message": PRIVATE,
    "Email": PRIVATE,
}
SERVER = ("--key", "1", "1")
CHUNK = ("--file", "1", "2")


class GitleaksTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="guard import ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.inputs = self.root / "security-reports"
        self.inputs.mkdir()
        self.folder = self.inputs / "gitleaks"
        self.first = self.folder / "1.json"
        self.deployment = samples("fix")["deployment.json"]
        self.write("deployment.json", self.deployment)
        grant = dict(
            app="customer", environment="production", api="demo", operation="read", data="public"
        )
        self.policy = {
            "project": "demo-fix",
            "keys": [
                {"ref": "demo-server", "purpose": "server"},
                {
                    "ref": "demo-public",
                    "purpose": "public",
                    "state": "current",
                    "allowed": [grant],
                    "granted": [grant],
                },
            ],
        }
        self.write("key-policy.json", self.policy)

    def write(self, name, data):
        (self.inputs / name).write_text(json.dumps(data), encoding="utf-8")

    def cli(self, script, args, data="", invalid=False):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(ROOT / "scripts" / script), *args],
            cwd=self.root,
            input=data,
            text=True,
            capture_output=True,
            timeout=10,
        )
        out = proc.stdout + proc.stderr
        self.assertNotIn(PRIVATE, out)
        self.assertNotIn("91033781", out)
        self.assertNotIn("Traceback", out)
        self.assertEqual(proc.returncode, 2 if invalid else 0, out)
        return out

    def convert(
        self, *args, number="1", surface="build", target=TARGET, ci=CI, rows=None, invalid=False
    ):
        raw = json.dumps([HIT] if rows is None else rows)
        return self.cli(
            "import_gitleaks.py",
            ["--target", *target, "--surface", surface, "--report", number, *ci, *args],
            raw,
            invalid,
        )

    def review(self, expected):
        saved = self.root / "results"
        out = self.cli("review.py", ["--save-to", str(saved)], invalid=expected == "invalid")
        if expected == "invalid":
            self.assertFalse(saved.exists())
            return
        path = next(folder for folder in saved.iterdir() if folder.name in out)
        raw = (path / "ledger.json").read_text(encoding="utf-8")
        html = (path / "report.html").read_text(encoding="utf-8")
        for value in (
            PRIVATE,
            "91033781",
            "demo-server",
            "demo-public",
            "demo-web-42",
            "ci-42",
            "file-2",
        ):
            self.assertNotIn(value, out + raw + html)
        data = json.loads(raw)
        self.assertTrue(data["redacted"])
        self.assertEqual(data["version"], 13)
        keys = data["keys"]
        self.assertEqual(keys["decision"], expected, out)
        for item in keys["scans"]:
            for text in (html, out):
                self.assertIn(f"Gitleaks 보고서 {item['report']}번", text)
                self.assertIn(f"발견 {item['count']}건", text)
                for reason in item["gaps"]:
                    self.assertIn(reason, text)
        return data, out

    def test_input_path_never_prints_file_name_or_mutates_source(self):
        raw = self.root / (PRIVATE + " report.json")
        original = json.dumps([HIT])
        raw.write_text(original, encoding="utf-8")
        self.convert("--input", str(raw), *SERVER, *CHUNK, rows=[None])
        self.review("block")
        self.assertEqual(raw.read_text(encoding="utf-8"), original)

    def test_missing_malformed_or_linked_input_never_writes(self):
        raw = self.root / (PRIVATE + ".json")
        self.convert("--input", str(raw), invalid=True)
        raw.write_text("{", encoding="utf-8")
        self.convert("--input", str(raw), invalid=True)
        other = self.root / (PRIVATE + "-link.json")
        other.symlink_to(raw)
        raw.write_text(json.dumps([HIT]), encoding="utf-8")
        self.convert("--input", str(other), invalid=True)
        self.assertFalse(self.folder.exists())

    def test_preview_and_minimal_alias_only_output(self):
        self.convert(*SERVER, *CHUNK, "--preview")
        self.assertFalse(self.folder.exists())
        self.convert(*SERVER, *CHUNK)
        raw = self.first.read_text(encoding="utf-8")
        for token in (PRIVATE, "91033781", "REDACTED", "Secret", "File", "RuleID"):
            self.assertNotIn(token, raw)
        self.assertEqual(json.loads(raw)["hits"], [{"file": "file-2", "ref": "demo-server"}])
        if os.name == "posix":
            self.assertEqual(self.first.stat().st_mode & 0o077, 0)
        self.convert(number="1", rows=[], invalid=True)
        self.assertEqual(self.first.read_text(encoding="utf-8"), raw)

    def test_source_hold_then_build_block_without_claiming_file_coverage(self):
        self.convert(*SERVER, surface="source")
        data, out = self.review("hold")
        self.assertIn("변경 검토에서만 발견", out)
        self.assertEqual(data["scope"]["checked"], 0)
        self.convert(*SERVER, *CHUNK, number="2")
        data, out = self.review("block")
        self.assertEqual(len(data["keys"]["findings"]), 1)
        self.assertEqual(len(data["keys"]["findings"][0]["locations"]), 2)
        self.assertIn("배포 파일(지연 로딩 청크)", out)
        self.assertEqual(data["scope"]["state"], "partial")
        self.assertFalse((self.inputs / "coverage.json").exists())

    def test_public_grant_and_server_reference_follow_aliases_after_reordering(self):
        self.write("coverage.json", samples("fix")["coverage.json"])
        self.convert("--key", "1", "2", *CHUNK)
        self.policy["keys"].reverse()
        self.write("key-policy.json", self.policy)
        self.deployment["targets"][0]["files"].reverse()
        self.write("deployment.json", self.deployment)
        data, out = self.review("clear")
        self.assertIn("키 1번 · 설정 권한은 승인 범위 내 · 공개용", out)
        self.assertIn("지연 로딩 청크", out)
        public = self.policy["keys"][0]
        public["granted"].append(dict(public["granted"][0], operation="write"))
        self.write("key-policy.json", self.policy)
        self.assertIn("승인 범위를 넘는 권한", self.review("hold")[1])

    def test_unmapped_rows_remain_distinct_and_never_inherit_identity(self):
        self.write("coverage.json", samples("fix")["coverage.json"])
        self.convert(*CHUNK, "--file", "2", "1", rows=[HIT, HIT])
        data, out = self.review("hold")
        self.assertEqual([item["number"] for item in data["keys"]["findings"]], [3, 4])
        self.assertIn("용도 미확인", out)

    def test_missing_file_link_cannot_assert_delivery(self):
        self.convert(*SERVER)
        data, out = self.review("hold")
        self.assertIn("실제 배포 포함 여부", out)
        self.assertNotIn("변경 검토에서만 발견", out)
        self.assertNotIn("배포 차단", out)

    def test_empty_array_does_not_create_clean_evidence(self):
        self.convert(rows=[])
        data, out = self.review("hold")
        self.assertIn("발견 0건", out)
        self.assertEqual(data["keys"]["findings"], [])
        self.assertEqual(data["scope"]["checked"], 0)

    def test_mismatched_and_missing_ci_cannot_assert_or_clear_exposure(self):
        self.write("coverage.json", samples("fix")["coverage.json"])
        self.convert(*SERVER, *CHUNK, ci=())
        self.convert(*SERVER, *CHUNK, ci=("--ci", "other", "ci-42", "1"), number="2")
        self.convert(*SERVER, *CHUNK, ci=("--ci", "demo-ci", "ci-41", "1"), number="3")
        self.convert(*SERVER, *CHUNK, ci=("--ci", "demo-ci", "ci-42", "2"), number="4")
        data, out = self.review("hold")
        self.assertEqual(data["keys"]["findings"], [])
        self.assertEqual(data["keys"]["targets"], ["hold"])
        self.assertIn("실행 출처 미확인", out)
        self.assertIn("실행 출처 불일치", out)
        self.assertIn("실행 번호 불일치", out)
        self.assertIn("검사 기준 버전 불일치", out)

    def test_stale_build_and_foreign_report_do_not_affect_other_apps(self):
        self.write("coverage.json", samples("fix")["coverage.json"])
        self.convert(*SERVER, *CHUNK)
        scan = json.loads(self.first.read_text())
        self.write("gitleaks/1.json", dict(scan, artifact=PRIVATE))
        data, out = self.review("hold")
        self.assertIn("산출물 불일치", out)
        self.assertFalse(data["keys"]["findings"])
        self.write("gitleaks/1.json", dict(scan, project=PRIVATE))
        data, out = self.review("hold")
        self.assertEqual(data["keys"]["targets"], ["clear"])
        self.assertIsNone(data["keys"]["scans"][0]["target"])

    def test_multi_app_block_without_coverage_and_legacy_redaction(self):
        second = deepcopy(self.deployment["targets"][0])
        second["app"] = "admin"
        self.deployment["targets"].append(second)
        self.write("deployment.json", self.deployment)
        (self.inputs / "apps/10").mkdir(parents=True)
        self.write(
            "apps/10/project-scope.json",
            dict(
                project="demo-fix",
                app="customer",
                environment="production",
                build=42,
                artifact="demo-web-42",
                features={"web": "used"},
            ),
        )
        self.write(
            "external.json",
            [dict(id=PRIVATE, title=PRIVATE, severity="high", control="general", verdict="confirmed")],
        )
        self.convert(*SERVER, *CHUNK)
        data, out = self.review("block")
        self.assertEqual(data["keys"]["targets"], ["block", "hold"])
        self.assertIn("배포 차단", out)
        self.assertEqual(data["apps"]["targets"][0]["project"]["areas"]["01"]["status"], "fix")

    def test_unredacted_malformed_and_history_input_leave_no_output(self):
        for row in (
            dict(HIT, Secret=PRIVATE),
            dict(HIT, Secret="partial..."),
            dict(HIT, StartLine=True),
            dict(HIT, Commit=PRIVATE),
            dict(HIT, RuleID=None),
            {},
            None,
        ):
            with self.subTest(row_type=type(row).__name__):
                self.convert(rows=[HIT, row], invalid=True)
        self.convert(rows={"results": [HIT]}, invalid=True)
        self.assertFalse(self.folder.exists())

    def test_bad_links_or_target_cannot_write_an_import(self):
        for args in (
            ("--key", "1", "9"),
            ("--file", "3", "1"),
            (*CHUNK, *CHUNK),
            (*SERVER, *SERVER),
            ("--key", PRIVATE, "2"),
        ):
            self.convert(*args, invalid=True)
        self.convert(*CHUNK, surface="source", invalid=True)
        self.convert(*CHUNK, target=(*TARGET[:-1], PRIVATE), invalid=True)
        self.convert(*SERVER, target=(PRIVATE, *TARGET[1:]), invalid=True)
        self.convert(number=PRIVATE, invalid=True)
        self.assertFalse(self.folder.exists())

    def test_symlinks_and_raw_reports_in_normalized_folder_are_rejected(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.folder.symlink_to(outside, target_is_directory=True)
        self.convert(invalid=True)
        self.assertEqual(list(outside.iterdir()), [])
        self.review("invalid")

    def test_normalized_format_rejects_unknown_fields_and_unsafe_names(self):
        self.convert(*SERVER, *CHUNK)
        scan = json.loads(self.first.read_text())
        for bad in (
            [HIT],
            dict(scan, hits=[{"Secret": PRIVATE}]),
            dict(scan, source=[]),
            dict(scan, build=False),
            dict(scan, surface="source"),
            dict(scan, unknown=PRIVATE),
        ):
            self.write("gitleaks/1.json", bad)
            self.review("invalid")
        self.write("gitleaks/1.json", scan)
        self.write(f"gitleaks/{PRIVATE}.json", scan)
        self.review("invalid")
