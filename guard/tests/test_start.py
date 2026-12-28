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
import guard_source as source  # noqa: E402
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

    def test_package_counts_separate_libraries_empty_output_and_local_paths(self):
        self.put("pnpm-workspace.yaml", "packages: []")
        self.put("apps/" + PRIVATE + "/package.json", "{}")
        self.put("apps/" + PRIVATE + "/dist/nested/chunk.js")
        self.put("apps/" + PRIVATE + "/.next/static/a.js.map")
        self.put("apps/other/package.json", "{}")
        self.put("apps/other/out/icon.png")
        data, text, paths = self.result()
        groups = data["first_run"]["packages"]
        self.assertEqual(groups["states"], {"observed": 1, "empty": 1, "absent": 1})
        self.assertEqual(groups["total"], 3)
        self.assertEqual(data["first_run"]["next_action"], "packages")
        self.assertIn("공통 라이브러리", text)
        self.assertIn("배포 앱과의 연결은 미확인", text)
        self.assertNotIn("apps/other", text)
        self.assertIn(PRIVATE, "\n".join(scan.summary(data, paths)))
        observed = next(row for row in groups["rows"] if row["state"] == "observed")
        self.assertEqual(observed["counts"], {"js": 1, "map": 1})
        self.assertEqual(observed["directories"], 2)
        self.assertEqual(paths[observed["manifest"] - 1], Path("apps", PRIVATE, "package.json"))

    def test_output_beyond_console_limit_is_prioritized_and_locations_are_local(self):
        for n in range(12):
            self.put(f"lib{n}/package.json", "{}")
        self.assertEqual(self.result()[0]["first_run"]["next_action"], "scope")
        self.put("web/package.json", "{}")
        self.put("web/dist/page.html")
        report, output, _ = self.result()
        self.assertEqual(report["first_run"]["packages"]["total"], 14)
        self.assertIn("패키지 14번", output)
        self.assertIn("상세 생략 6곳", output)
        self.assertIn("--locations", output)

    def test_large_source_only_does_not_invalidate_metadata(self):
        self.put("large.js")
        self.put("dist/page.js")
        with patch.object(source, "MAX_FILE", 3):
            data, output, _ = self.result(2)
        self.assertIn("크기 한도를 넘는 파일은 별도로", output)
        self.assertEqual(data["first_run"]["artifacts"]["status"], "counted")
        self.assertEqual(data["first_run"]["next_action"], "source_gap")

    def test_package_gaps_do_not_erase_other_packages_or_counts(self):
        for n in ("a", "b", "c"):
            self.put(f"{n}/package.json", "{}")
            self.put(f"{n}/dist/output.html")
        for n in ("a", "b"):
            Path(f"{n}/dist/link").symlink_to("../")
        data, _, _ = self.result()
        info = data["first_run"]
        self.assertEqual(info["packages"]["states"], dict(absent=1, partial=2, observed=1))
        self.assertEqual(info["artifacts"]["total"], 3)
        self.assertEqual(info["artifacts"]["status"], "partial")
        self.assertEqual(info["next_action"], "artifact_gap")

    def test_many_packages_share_budgets_and_limit_only_the_details(self):
        for n in range(6):
            self.put(f"site{n}/package.json", "{}")
            self.put(f"site{n}/out/page.html")
        with (
            patch.object(artifacts, "LIMIT", 4),
            patch.object(artifacts, "MAX_ROWS", 3),
            patch.object(artifacts, "DISPLAY_ROWS", 2),
        ):
            data, text, paths = self.result()
        packages = data["first_run"]["packages"]
        self.assertEqual(packages["total"], 7)
        self.assertEqual(packages["states"], dict(absent=1, observed=4, partial=2))
        self.assertEqual(packages["omitted"], 4)
        self.assertEqual(len(packages["rows"]), 3)
        self.assertIn("상세 생략 5곳", text)
        self.assertIn("상세 생략 4곳", "\n".join(scan.summary(data, paths)))
        self.assertEqual(data["first_run"]["artifacts"]["counts"], {"html": 4})

    def test_limits_before_stack_identification_do_not_look_complete(self):
        self.put("dist/site.js")
        self.put("app/package.json", "{}")
        self.put("app/dist/other.js")
        with patch.object(source, "MAX_FILE", 1), patch.object(source, "MAX_DEPTH", 0):
            data, text, _ = self.result(2)
        self.assertEqual(data["stacks"], [])
        self.assertEqual(data["first_run"]["artifacts"]["status"], "partial")
        self.assertIsNone(data["first_run"]["packages"]["rows"][0]["manifest"])
        self.assertIn("부분 집계", text)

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
            (["project-scope.json"], "prepare"),
            (["project-scope.json", deploy], "prepare"),
            (["project-scope.json", deploy, "coverage.json"], "review"),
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
