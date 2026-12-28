"""First-run checks use isolated local metadata and nonfunctional synthetic samples."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import guard_artifacts as artifacts  # noqa: E402
import guard_start as start  # noqa: E402
import scan  # noqa: E402
from test_scan import FRONT, PRIVATE  # noqa: E402


class StartTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        self.put("package.json", "{}")

    def put(self, name, value=PRIVATE):
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def result(self, code=0, tool="mock", **opts):
        with (
            patch.object(scan, "executable", return_value=tool),
            patch.object(scan, "gitleaks", return_value=[]) as calls,
        ):
            report, paths = scan.scan(**opts)
        self.assertEqual(report["exit_code"], code)
        output = "\n".join(scan.summary(report))
        for value in (str(Path.cwd()), PRIVATE, "NEXT_PUBLIC", "GUARD_PROBE"):
            self.assertNotIn(value, json.dumps(report) + output)
        if "first_run" in report:
            self.assertEqual(output.count("다음 행동 · "), 1)
        for call in calls.call_args_list:
            self.assertNotIn(PRIVATE.encode(), call.args[2])
        return report, output, paths

    def test_candidate_and_missing_tool_both_visible_before_evidence(self):
        self.put("app.js", FRONT)
        self.put("security-reports/account-policy.json")
        result, text, _ = self.result(2, tool=None)
        self.assertEqual(result["first_run"]["next_action"], "public_name")
        self.assertIn("일부 미완료", text.splitlines()[0])
        self.assertIn("후보 1건", text.splitlines()[0])
        self.assertIn("Gitleaks 실행 파일 없음", text)
        self.assertIn("내용 미검토", text)
        self.assertNotIn("review ci accounts", text)

    def test_no_inspection_is_not_zero_and_preview_skips_all_additions(self):
        report, text, _ = self.result(2, tool=None)
        self.assertEqual(report["first_run"]["next_action"], "tool")
        self.assertNotIn("후보 0건", text)
        self.assertIn("미검사", text.splitlines()[0])
        with (
            patch.object(start, "inputs", side_effect=AssertionError),
            patch.object(artifacts.Artifacts, "inspect", side_effect=AssertionError),
        ):
            for opts in ({"preview": True}, {"first_run": False}):
                result, output, _ = self.result(**opts)
                self.assertNotIn("first_run", result)
                self.assertNotIn("다음 행동", output)

    def test_unknown_root_does_not_descend(self):
        Path("child").mkdir()
        os.chdir("child")
        self.put("app/package.json", "{}")
        self.put("app/dist/site.js")
        self.put("security-reports/account-junit.xml")
        with patch.object(start, "inputs", side_effect=AssertionError):
            report, _, paths = self.result(2)
        self.assertFalse(paths)
        self.assertEqual(report["first_run"]["next_action"], "root")
        self.assertIsNone(report["first_run"]["artifacts"]["total"])

    def test_monorepo_counts_only_output_metadata_without_opening_files(self):
        for name in (
            "dist/chunks/" + PRIVATE + ".mjs",
            "out/site.htm",
            "build/main.CSS",
            ".next/static/chunks/main.js.map",
            ".output/public/a.json",
            "apps/nested/dist/site.cjs",
            "apps/nested/dist/site.js.br",
            "out/main.js.gz",
            ".next/server/do-not-count.js",
            ".next/cache/cache.js",
            ".output/server/unused.js",
            "node_modules/lib/dist/file.js",
            "dist/NODE_MODULES/lib/lib.js",
            "other/dist/excluded.js",
            "out/.dot/file.js",
            "build/noext",
            "out/irrelevant.txt",
            "dist/site.compressed",
            "security-reports/account-policy.json",
            "security-reports/account-junit.xml",
        ):
            self.put(name)
        self.put("apps/nested/package.json", "{}")
        opened = []
        original = os.open

        def observe(name, flags, *args, **kwargs):
            if not flags & os.O_DIRECTORY and not Path(name).is_absolute():
                opened.append(name)
            return original(name, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=observe):
            data, output, paths = self.result()
        self.assertEqual(opened, ["package.json"] * 2)
        self.assertEqual(len(paths), 2)
        info = data["first_run"]
        self.assertEqual(
            info["artifacts"],
            {
                "status": "counted",
                "directories": 6,
                "total": 8,
                "counts": dict(js=2, html=1, css=1, json=1, map=1, compressed=2),
            },
        )
        self.assertEqual(info["next_action"], "ci")
        self.assertIn("내용과 배포 여부 미확인", output)
        self.assertIn("review ci accounts", output)
        self.assertEqual(data["candidates"], 0)

    def test_links_pipes_and_hard_links_cannot_claim_complete(self):
        self.put("out/a.html")
        link = self.put("dist/item.js")
        os.link(link, "dist/another.js")
        os.mkfifo("dist/pipe.js")
        Path(".next").mkdir()
        Path(".next/static").symlink_to("../out")
        Path(".output").symlink_to("out")
        Path("build").symlink_to("out")
        Path("out/parent").symlink_to("..")
        report, text, _ = self.result()
        self.assertEqual(report["first_run"]["artifacts"]["counts"], {"html": 1})
        self.assertEqual(report["first_run"]["next_action"], "artifact_gap")
        self.assertIn("부분 집계", text)

    def test_empty_missing_and_limited_are_distinct(self):
        self.assertIn("기본 출력 폴더 미발견", self.result()[1])
        Path("dist").mkdir()
        self.assertIn("대상 형식 파일 미발견", self.result()[1])
        self.put("dist/a/b/c.js")
        self.put("dist/a/b/d.js")
        self.assertEqual(self.result()[0]["first_run"]["next_action"], "artifacts")
        for name in ("LIMIT", "DEPTH"):
            with patch.object(artifacts, name, 1):
                report, text, _ = self.result()
                self.assertEqual(report["first_run"]["artifacts"]["status"], "partial")
                self.assertIn("발견 여부 미확인", text)
                self.assertNotIn("미발견", text)

    def test_truncated_findings_do_not_assume_only_names(self):
        self.put("app.js", FRONT * 2)
        with patch.object(scan, "MAX_HITS", 1):
            data, _, _ = self.result(2)
        self.assertEqual(data["first_run"]["next_action"], "candidate")

    def test_unsafe_report_inputs_do_not_change_source_status(self):
        self.put("outside/file.txt")
        Path("security-reports").symlink_to("outside")
        data, _, _ = self.result()
        self.assertEqual(data["first_run"]["next_action"], "unreadable")

    def test_route_uses_only_registered_filenames(self):
        policy, junit, checks = "account-policy.json", "account-junit.xml", "account-checks.json"
        old, report = "previous-ledger.json", "findings.json"
        deploy, test, web = "deployment.json", "build-probe.json", "browser-probe.json"
        for files, expected in (
            ([], None),
            ([old], "current"),
            ([old, report], "history_scope"),
            ([old, report, "history-scope.json"], "history"),
            (["recheck.json"], "issues"),
            (["recheck.json", report], "review"),
            ([policy], "tests"),
            ([junit], "policy"),
            ([policy, checks], "ci"),
            ([policy, junit], "ci"),
            ([checks, junit], "duplicate"),
            ([deploy, "apps"], "apps"),
            ([old, policy, junit], "history"),
            (["apps"], "apps_deployment"),
            (["apps", policy], "apps_conflict"),
            (["history-scope.json"], "evidence"),
            (["gitleaks"], "evidence"),
            ([deploy, test, web, "egress-tshark.json"], "egress_inputs"),
            ([test], "build_inputs"),
            ([deploy, test], "build"),
            ([deploy, test, web], "browser"),
            ([deploy, test, web, "egress-probe.json"], "egress"),
            ([deploy, test, "egress-probe.json"], "browser_inputs"),
        ):
            with self.subTest(files=files):
                self.assertEqual(start.route(set(files)), expected)
