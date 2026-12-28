"""Local source checks use temporary projects and manufactured, nonfunctional data."""

import io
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
import guard_source as source  # noqa: E402
import scan  # noqa: E402

PRIVATE = "private-example-marker"
# Deliberately artificial high-entropy text, assembled only inside the synthetic project.
SAMPLE = "q3R7T6w2zT1" + "dU8oQa0Pv4l9rXYZ"
FRONT = "export const test = process.env.NEXT_PUBLIC_APP_SIGNING_KEY;\n"
HIT = {"Secret": "REDACTED", "RuleID": PRIVATE, "Match": PRIVATE, "StartLine": 1}


class ScanTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="guard local ")
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.project = self.home / "project"
        self.project.mkdir()
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(self.project)

    def put(self, name, value):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else value.encode())
        return path

    def cli(self, *args, code=0, env=None):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", ROOT / "scripts/scan.py", *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        text = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, code, text)
        for value in (SAMPLE, "NEXT_PUBLIC_APP_SIGNING_KEY", "Traceback", str(self.project)):
            self.assertNotIn(value, text)
        if "--locations" not in args:
            self.assertNotIn(PRIVATE, text)
        return text

    def test_preview_does_not_execute_tools_or_read_source(self):
        self.put("pnpm-workspace.yaml", "packages: []")
        self.put(
            "apps/site/package.json", '{"devDependencies":{"vite":"*"},"dependencies":{"react":"*"}}'
        )
        self.put("apps/site/src/widget.tsx", b"\xff")
        self.put("apps/api/requirements.txt", "Django==5\n# Flask\nfastapi[standard]>=1")
        self.put("apps/worker/build.gradle.kts", "invalid build")
        with patch.object(scan, "executable", side_effect=AssertionError):
            data, _ = scan.scan(preview=True)
        self.assertEqual(
            data["stacks"],
            ["Django", "FastAPI", "Gradle", "Node.js", "Python", "React", "Vite", "pnpm"],
        )
        self.assertEqual(data["files"], 5)
        self.assertIsNone(data["findings"])
        self.assertIsNone(data["candidates"])
        self.assertEqual(data["checks"]["gitleaks"], {"selected": 5, "checked": 0})
        self.assertEqual(json.loads(self.cli("--json", "--preview")), data)

    def test_metadata_only_opens_no_project_files_and_runs_no_checks(self):
        self.put("package.json", b"\xff")
        self.put("requirements.txt", "django")
        self.put(PRIVATE + ".ts", FRONT)
        self.put("dist/hidden.js", FRONT)
        self.put("security-reports/account-checks.json", PRIVATE)
        before = set(self.project.rglob("*"))
        with (
            patch.object(source, "read_source", side_effect=AssertionError),
            patch.object(scan, "executable", side_effect=AssertionError),
            patch.object(scan.guard_start, "inputs", side_effect=AssertionError),
            patch.object(scan.Artifacts, "inspect", side_effect=AssertionError),
        ):
            data, _ = scan.scan(metadata_only=True)
        self.assertEqual(data["mode"], "preview")
        self.assertTrue(data["metadata_only"])
        self.assertEqual(data["stacks"], ["Node.js", "Python"])
        self.assertEqual(data["files"], 3)
        self.assertEqual(data["checks"]["public_names"], {"selected": 1, "checked": 0})
        self.assertEqual(data["checks"]["gitleaks"]["checked"], 0)
        self.assertIsNone(data["candidates"])
        self.assertIsNone(data["findings"])
        self.assertNotIn("first_run", data)
        self.assertEqual(json.loads(self.cli("--metadata-only", "--json")), data)
        text = self.cli("--metadata-only", "--preview")
        self.assertIn("범위 집계 완료 · 보안 검사 미실시", text)
        self.assertIn("프로젝트 파일 내용은 열지 않았습니다", text)
        self.assertEqual(text.count("다음 행동 · "), 1)
        self.assertNotIn("후보 0건", text)
        self.assertNotIn("Gitleaks", text)
        self.assertEqual(set(self.project.rglob("*")), before)

    def test_scope_does_not_confuse_unknown_root_with_zero_files(self):
        self.put("api/manage.py", PRIVATE)
        missing = self.cli("--metadata-only", code=2)
        self.assertIn("하위 폴더 미집계", missing)
        self.assertNotIn("링크 제외", missing)
        Path("manage.py").symlink_to("api/manage.py")
        os.link("api/manage.py", "pyproject.toml")
        text = self.cli("--metadata-only", code=2)
        self.assertIn("링크로 연결된 설정 파일", text)
        self.assertIn("심볼릭 링크 1건 · 하드 링크 1건", text)
        self.assertNotIn("설정 파일 없음", text)
        self.assertIn("프로젝트 루트", text)
        self.assertNotIn("선택 0개", text)
        self.assertNotIn("Django", text)
        self.assertEqual(text.count("다음 행동 · "), 1)

    def test_scope_explains_multiple_gaps_without_expanding_root(self):
        outer = self.home / "outside.ts"
        outer.write_text(PRIVATE)
        Path("link.ts").symlink_to(outer)
        os.link(outer, "copy.ts")
        self.put("package.json", "{}")
        self.put("pnpm-workspace.yaml", PRIVATE)
        self.put("apps/" + PRIVATE + ".ts", FRONT)
        with patch.object(source, "MAX_FILES", 1):
            data, _ = scan.scan(metadata_only=True)
            text = "\n".join(scan.summary(data))
        self.assertEqual(data["gaps"], {"limit": 2, "link": 2})
        self.assertEqual(data["links"], {"symbolic": 1, "hard": 1})
        self.assertEqual(data["limit_reasons"], {"files": 2})
        self.assertEqual(data["stacks"], ["Node.js", "pnpm"])
        self.assertEqual(data["exit_code"], 2)
        self.assertIn("파일 수 한도 1개 초과 · 파일 2개 제외", text)
        self.assertIn("심볼릭 링크 1건 · 하드 링크 1건", text)
        self.assertIn("공용 모듈", text)
        self.assertEqual(text.count("다음 행동 · "), 1)
        self.assertNotIn(PRIVATE, text + json.dumps(data))

    def test_scope_does_not_count_root_links_twice_when_other_manifest_is_usable(self):
        self.put("package.json", "{}")
        Path("manage.py").symlink_to("missing")
        data, _ = scan.scan(metadata_only=True)
        self.assertEqual(data["gaps"], {"link": 1})
        self.assertEqual(data["links"], {"symbolic": 1})
        self.assertEqual(data["stacks"], ["Node.js"])

    def test_scope_rejects_check_modes_and_path_output(self):
        for flag in ("--locations", "--parallel", "--build", "--browser", "--egress", "--demo-build"):
            with self.subTest(flag=flag):
                text = self.cli("--metadata-only", flag, code=2)
                self.assertIn("옵션을 확인", text)

    def test_scope_lists_unique_nested_roots_after_selection_limits(self):
        self.put("package.json", "{}")
        self.put("a.ts", "x")
        self.put("z/" + PRIVATE + "/package.json", b"\xff")
        self.put("z/" + PRIVATE + "/pnpm-workspace.yaml", "{}")
        self.put("z/" + PRIVATE + "/api/manage.py", "x")
        for limit, reason in (("MAX_FILES", "files"), ("MAX_TOTAL", "total_size")):
            with self.subTest(limit=limit), patch.object(source, limit, 1):
                rows = []
                report, selected = scan.scan(metadata_only=True, root_paths=rows)
                self.assertEqual(selected, [Path("a.ts")])
                self.assertEqual(report["limit_reasons"], {reason: 4})
                self.assertEqual(report["exit_code"], 2)
                self.assertEqual(
                    report["subprojects"], {"status": "counted", "count": 2, "limited": 2}
                )
                root = Path("z") / PRIVATE
                self.assertCountEqual(rows, [root, root / "api"])
                text = "\n".join(scan.summary(report))
                self.assertIn("--metadata-only --list-roots", text)
                self.assertNotIn(PRIVATE, json.dumps(report) + text)
                self.assertIn(PRIVATE, "\n".join(scan.summary(report, root_paths=rows)))
        with patch.object(source, "MAX_FILE", 1):
            self.assertEqual(scan.scan(metadata_only=True)[0]["subprojects"]["count"], 2)

    def test_scope_collects_no_linked_excluded_or_special_roots(self):
        self.put("package.json", "{}")
        self.put(".internal/manage.py", "")
        self.put("node_modules/pkg/package.json", "{}")
        self.put("not-a-root/index.ts", "")
        self.put("app/package.json", "{}")
        Path("copy").symlink_to("app", target_is_directory=True)
        Path("not-a-root/manage.py").symlink_to("../app/package.json")
        self.put("not-a-root/other", "")
        os.link("not-a-root/other", "not-a-root/go.mod")
        os.mkfifo("not-a-root/pom.xml")
        rows = []
        data, _ = scan.scan(metadata_only=True, root_paths=rows)
        self.assertEqual(rows, [Path("app")])
        self.assertEqual(data["links"], {"symbolic": 2, "hard": 1})
        self.assertEqual(data["subprojects"], {"status": "partial", "count": 1, "limited": 0})
        self.assertIn("일부만 집계 1곳", "\n".join(scan.summary(data)))

    def test_scope_distinguishes_missing_root_partial_traversal_and_empty(self):
        self.put("apps/web/package.json", "{}")
        for stage in ("absent", "too_many_entries"):
            if stage == "too_many_entries":
                self.put("manage.py", "")
            with patch.object(source, "MAX_ENTRIES", 1):
                data, _ = scan.scan(metadata_only=True)
                self.assertEqual(
                    data["subprojects"], {"status": "not_counted", "count": None, "limited": None}
                )
                text = "\n".join(scan.summary(data, root_paths=[]))
                self.assertIn("하위 폴더 미집계", text)
                self.assertNotIn("선택 0개", text)
                self.assertNotIn("0곳", text)
        for limit, cap in (("MAX_DEPTH", 1), ("MAX_ENTRIES", 2)):
            with patch.object(source, limit, cap):
                data, _ = scan.scan(metadata_only=True)
                self.assertEqual(
                    data["subprojects"], {"status": "partial", "count": 0, "limited": 0}
                )
                self.assertIn("일부만 집계 0곳", "\n".join(scan.summary(data)))
        os.chdir("apps/web")
        data, _ = scan.scan(metadata_only=True)
        self.assertEqual(data["subprojects"], {"status": "counted", "count": 0, "limited": 0})
        self.assertIn("확인한 범위 0곳", "\n".join(scan.summary(data, root_paths=[])))

    def test_scope_limits_display_without_repeating_walk_or_reading_files(self):
        self.put("package.json", "{}")
        for i in range(source.MAX_ROOT_ROWS + 2):
            self.put(f"apps/{i:02}/package.json", "{}")
        calls = []
        for rows in (None, []):
            with (
                patch.object(os, "scandir", wraps=os.scandir) as walk,
                patch.object(os, "stat", wraps=os.stat) as stat,
                patch.object(os, "open", wraps=os.open) as opened,
                patch.object(source, "read_source", side_effect=AssertionError),
                patch.object(scan, "executable", side_effect=AssertionError),
                patch.object(scan.guard_start, "inputs", side_effect=AssertionError),
                patch.object(scan.Artifacts, "inspect", side_effect=AssertionError),
                patch.object(subprocess, "run", side_effect=AssertionError),
                patch("socket.socket", side_effect=AssertionError),
            ):
                data, _ = scan.scan(metadata_only=True, root_paths=rows)
            self.assertTrue(all(c.args[1] & os.O_DIRECTORY for c in opened.call_args_list))
            self.assertEqual(walk.call_count, source.MAX_ROOT_ROWS + 4)
            calls.append((walk.call_count, stat.call_count, opened.call_count, data))
        self.assertEqual(calls[0], calls[1])
        self.assertEqual(len(rows), source.MAX_ROOT_ROWS)
        self.assertEqual(data["subprojects"]["count"], source.MAX_ROOT_ROWS + 2)
        self.assertEqual(data["exit_code"], 0)
        self.assertIn("표시 생략 · 2곳", "\n".join(scan.summary(data, root_paths=rows)))

    def test_scope_prioritizes_late_limited_folders_including_nested_paths(self):
        self.put("package.json", "{}")
        for folder in ("a", "b", "c", "z", "z/web"):
            self.put(f"{folder}/package.json", "{}")
        self.put("z/web/x.ts", "x")
        # Only the last file is skipped. Both z/web and its enclosing project z overlap it.
        for max_rows in (1, 3):
            with patch.object(source, "MAX_FILES", 6), patch.object(source, "MAX_ROOT_ROWS", max_rows):
                rows = []
                report, _ = scan.scan(metadata_only=True, root_paths=rows)
            self.assertEqual(report["limit_reasons"], {"files": 1})
            self.assertEqual(
                report["subprojects"], {"status": "counted", "count": 5, "limited": 2}
            )
            self.assertEqual(rows, [Path("z/web"), Path("z"), Path("a")][:max_rows])
            text = "\n".join(scan.summary(report, root_paths=rows))
            self.assertIn(f"표시 생략 · {5 - max_rows}곳", text)
            self.assertEqual("그 외 확인한 폴더" in text, max_rows == 3)

    def test_list_roots_only_in_explicit_terminal_mode_with_escaped_relative_paths(self):
        self.put("manage.py", "")
        unusual = PRIVATE + "\n\x1b[2J$test`\u202e"
        self.put(unusual + "/package.json", "{}")
        self.put("한글 앱/package.json", "{}")
        mode = ["--metadata-only", "--list-roots"]
        for flags in (
            mode[1:],
            mode + ["--preview"],
            mode + ["--json"],
            mode + ["--locations"],
            mode + ["--parallel"],
        ):
            self.assertIn("옵션을 확인", self.cli(*flags, code=2))
        self.assertIn("리디렉션", self.cli(*mode, code=2))
        self.assertNotIn(PRIVATE, self.cli("--metadata-only"))
        self.assertNotIn(PRIVATE, self.cli("--metadata-only", "--json"))
        with (
            patch.object(sys, "argv", ["scan.py", *mode]),
            patch.object(sys, "stdout", new_callable=io.StringIO) as stream,
            patch.object(stream, "isatty", return_value=True),
        ):
            self.assertEqual(scan.main(), 0)
        text = stream.getvalue()
        self.assertNotIn(str(self.project), text)
        for char in ("\x1b", "\u202e", "$", "`"):
            self.assertNotIn(char, text)
        korean = next(p.name for p in Path().iterdir() if p.is_dir() and p.name != unusual)
        self.assertIn(korean, text)
        paths = [json.loads(line) for line in text.splitlines() if line.startswith('  "')]
        self.assertCountEqual(paths, [unusual, korean])

    def test_source_limit_guidance_without_metadata_fields(self):
        self.put("package.json", "{}")
        self.put("web/package.json", "{}")
        with (
            patch.object(source, "MAX_FILES", 1),
            patch.object(scan, "executable", return_value="tool"),
            patch.object(scan, "gitleaks", return_value=[]),
        ):
            report, _ = scan.scan()
        self.assertNotIn("subprojects", report)
        self.assertIn("공용 모듈", "\n".join(scan.summary(report)))

    def test_no_root_manifest_does_not_descend_or_scan(self):
        self.put("other/package.json", "{}")
        self.put("other/index.js", FRONT)
        self.put("package.json.link", "{}")
        Path("package.json").symlink_to("other/package.json")
        with patch.object(scan, "gitleaks", side_effect=AssertionError):
            data, files = scan.scan()
        self.assertEqual(files, [])
        self.assertEqual(data["gaps"], {"no_project": 1})
        self.assertIn("미검사", self.cli(code=2))
        self.assertNotIn("후보 0건", self.cli(code=2))

    def test_excluded_paths_never_reach_scanner(self):
        self.put("package.json", "{}")
        for name in (
            ".env",
            ".env.local",
            ".git/secrets.ts",
            "dist/chunk.js",
            "node_modules/a.js",
            "vendor/a.js",
            "security-reports/input.json",
            "runtime/db.py",
            "a.bin",
            "pnpm-lock.yaml",
        ):
            self.put(name, PRIVATE)
        with (
            patch.object(scan, "executable", return_value="tool"),
            patch.object(scan, "gitleaks", return_value=[]) as tool,
        ):
            data, paths = scan.scan()
        self.assertEqual(paths, [Path("package.json")])
        self.assertEqual(tool.call_count, 1)
        self.assertEqual(tool.call_args.args[2], b"{}")
        self.assertEqual(data["excluded"], {"ignored": 9, "other": 1})
        self.assertEqual(data["exit_code"], 0)

    def test_symlinks_hardlinks_and_pipes_stay_outside_inputs(self):
        outside = self.home / "outer.js"
        outside.write_text(PRIVATE)
        self.put("go.mod", "module example")
        Path("folder").symlink_to(self.home, target_is_directory=True)
        Path("file.js").symlink_to(outside)
        os.link(outside, "other.js")
        os.mkfifo("pipe.js")
        with (
            patch.object(scan, "executable", return_value="tool"),
            patch.object(scan, "gitleaks", return_value=[]) as tool,
        ):
            data, paths = scan.scan()
        self.assertEqual(data["gaps"], {"link": 3, "unreadable": 1})
        self.assertEqual(paths, [Path("go.mod")])
        self.assertEqual(tool.call_count, 1)
        self.assertEqual(data["exit_code"], 2)

    def test_invalid_utf8_nuls_and_size_limits_are_not_clean(self):
        self.put("pom.xml", "a")
        self.put("long.java", "x" * 30)
        self.put("bad.xml", b"\xff")
        self.put("binary.kt", b"a\0")
        with (
            patch.object(source, "MAX_FILE", 20),
            patch.object(scan, "executable", return_value="tool"),
            patch.object(scan, "gitleaks", return_value=[]),
        ):
            data, paths = scan.scan()
        self.assertEqual(data["gaps"], {"limit": 1, "encoding": 2})
        self.assertEqual(paths, [Path("pom.xml")])
        self.assertEqual(data["exit_code"], 2)

    def test_traversal_and_project_limits_mark_gaps(self):
        self.put("go.mod", "module x")
        self.put("src/file.go", "package x")
        for limit, cap, reason, label in (
            ("MAX_FILES", 1, "files", "파일 수"),
            ("MAX_DEPTH", 0, "depth", "폴더 깊이"),
            ("MAX_ENTRIES", 1, "entries", "폴더 항목"),
            ("MAX_TOTAL", 10, "total_size", "전체 크기"),
            ("MAX_FILE", 3, "file_size", "파일당 크기"),
        ):
            with self.subTest(limit=limit), patch.object(source, limit, cap):
                data, _ = scan.scan(preview=True)
                self.assertIn("limit", data["gaps"])
                self.assertEqual(data["limit_reasons"], {reason: data["gaps"]["limit"]})
                self.assertIn(label + " 한도", "\n".join(scan.summary(data)))
                self.assertEqual(data["exit_code"], 2)

    def test_malformed_metadata_does_not_silence_independent_findings(self):
        self.put("package.json", '{"name":"x","name":"y"}')
        self.put("component.ts", FRONT)
        with (
            patch.object(scan, "executable", return_value="tool"),
            patch.object(scan, "gitleaks", return_value=[]),
        ):
            data, _ = scan.scan()
        self.assertEqual(data["gaps"], {"invalid_manifest": 1})
        self.assertEqual(data["exit_code"], 2)
        self.assertEqual(data["findings"], [dict(file=1, line=1, kind="public_name")])

    def test_missing_tool_keeps_public_names_and_no_raw_values(self):
        self.put("package.json", '{"dependencies":{"next":"*"}}')
        self.put(
            PRIVATE + ".js",
            FRONT + "process.env.NEXT_PUBLIC_ANALYTICS_ID\n"
            "VITE_APP_PASSWORD\nNUXT_PUBLIC_PRIVATE_KEY\nREACT_APP_SERVICE_ROLE_KEY\n"
            "SERVER_SIGNING_KEY\nVITE_PUBLIC_KEY\nNEXT_PUBLIC_SECRETARY\n",
        )
        with patch.object(scan, "BIN_DIRS", ()):
            data, paths = scan.scan()
        self.assertEqual(data["exit_code"], 2)
        self.assertEqual(data["gaps"], {"tool_missing": 1})
        self.assertEqual(data["checks"]["gitleaks"]["checked"], 0)
        self.assertEqual([hit["line"] for hit in data["findings"]], [1, 3, 4, 5])
        text = json.dumps(data) + "\n".join(scan.summary(data))
        self.assertNotIn(PRIVATE, text)
        self.assertNotIn("VITE_APP_PASSWORD", text)
        self.assertIn(PRIVATE, "\n".join(scan.summary(data, paths)))

    def test_missing_tool_with_no_web_source_is_unchecked(self):
        self.put("requirements.txt", "Django==5")
        with patch.object(scan, "executable", return_value=None):
            data, _ = scan.scan()
        text = "\n".join(scan.summary(data))
        self.assertIn("미검사", text)
        self.assertIsNone(data["candidates"])
        self.assertIsNone(data["findings"])
        self.assertNotIn("후보 0건", text)
        self.assertEqual(data["exit_code"], 2)

    def test_project_executable_is_not_trusted_even_through_link(self):
        tool = self.put("bin/gitleaks", PRIVATE)
        tool.chmod(0o700)
        (self.home / "gitleaks").symlink_to(tool)
        with patch.object(scan, "BIN_DIRS", (self.project / "bin", self.home)):
            self.assertIsNone(scan.executable())

    def test_only_redacted_valid_tool_result_is_accepted(self):
        for code, payload in (
            (0, [HIT]),
            (scan.HIT_CODE, []),
            (1, []),
            (0, {}),
            (scan.HIT_CODE, [dict(HIT, Secret=PRIVATE)]),
            (scan.HIT_CODE, [dict(HIT, StartLine=True)]),
            (scan.HIT_CODE, [dict(HIT, StartLine=3)]),
            (scan.HIT_CODE, [dict(HIT, RuleID="")]),
        ):
            proc = subprocess.CompletedProcess([], code, json.dumps(payload).encode(), b"")
            with self.subTest(code=code, payload=payload), patch("subprocess.run", return_value=proc):
                with self.assertRaises(ValueError):
                    scan.gitleaks("tool", self.home, b"abc", 5)

    def test_no_project_configuration_or_tool_metadata_is_propagated(self):
        self.put("Cargo.toml", PRIVATE)
        proc = subprocess.CompletedProcess([], scan.HIT_CODE, json.dumps([HIT]).encode(), b"")
        with (
            patch.object(scan, "executable", return_value="/tool"),
            patch("subprocess.run", return_value=proc) as run,
        ):
            data, _ = scan.scan()
        self.assertEqual(data["findings"], [dict(file=1, line=1, kind="pattern")])
        self.assertNotIn(PRIVATE, json.dumps(data))
        args, kwargs = run.call_args
        self.assertEqual(kwargs["input"], PRIVATE.encode())
        self.assertEqual(kwargs["env"], {})
        self.assertNotEqual(Path(kwargs["cwd"]), self.project)
        self.assertIn("--redact=100", args[0])
        self.assertNotIn(PRIVATE, str(args))
        self.assertEqual(data["exit_code"], 1)

    def test_tool_error_and_timeout_preserve_later_results(self):
        self.put("a.ts", FRONT)
        self.put("b.ts", "ok")
        self.put("package.json", "{}")
        bad = subprocess.CompletedProcess([], 0, b"[]", PRIVATE.encode())
        found = subprocess.CompletedProcess([], scan.HIT_CODE, json.dumps([HIT]).encode(), b"")
        with (
            patch.object(scan, "executable", return_value="/tool"),
            patch("subprocess.run", side_effect=[bad, subprocess.TimeoutExpired(PRIVATE, 1), found]),
        ):
            data, _ = scan.scan()
        self.assertEqual(data["exit_code"], 2)
        self.assertEqual(data["gaps"], {"timeout": 1, "tool_error": 1})
        self.assertEqual(data["checks"]["gitleaks"], {"selected": 3, "checked": 1})
        self.assertEqual(data["candidates"], 2)
        self.assertNotIn(PRIVATE, json.dumps(data))

    def test_limits_do_not_hide_partial_results(self):
        self.put("package.json", "{}")
        self.put("a.js", FRONT * 3)
        with (
            patch.object(scan, "MAX_HITS", 1),
            patch.object(scan, "TOOL_BUDGET", 0),
            patch.object(scan, "executable", return_value="/tool"),
            patch("subprocess.run", side_effect=AssertionError),
        ):
            data, _ = scan.scan()
        self.assertEqual(data["gaps"], {"truncated": 2, "timeout": 2})
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["candidates"], 3)
        self.assertEqual(data["exit_code"], 2)

    def test_no_positional_target_or_path_leak_on_usage_error(self):
        self.cli(PRIVATE, code=2)
        self.cli("--json", "--locations", code=2)

    @unittest.skipUnless(scan.executable(), "requires installed Gitleaks")
    def test_real_tool_clean_hit_and_fix_in_isolated_fixture(self):
        self.put("package.json", '{"dependencies":{"next":"*"},"scripts":{"preinstall":"never"}}')
        path = self.put(PRIVATE + ".js", "export const x = process.env.NEXT_PUBLIC_ANALYTICS_ID;\n")
        self.put(".gitleaks.toml", "invalid TOML")
        self.put(".gitleaksignore", PRIVATE)
        env = dict(os.environ, GITLEAKS_CONFIG_TOML="bad TOML", PATH=str(self.project))
        before = set(self.project.iterdir())
        clean = json.loads(self.cli("--json", env=env))
        self.assertEqual(clean["findings"], [])
        path.write_text(FRONT + "const api_key='" + SAMPLE + "';\n")
        data = json.loads(self.cli("--json", env=env, code=1))
        self.assertEqual([h["kind"] for h in data["findings"]], ["public_name", "generic"])
        self.assertEqual([h["line"] for h in data["findings"]], [1, 2])
        self.assertIn(PRIVATE, self.cli("--locations", env=env, code=1))
        path.write_text("export const x = 0;\n")
        self.assertEqual(json.loads(self.cli("--json", env=env)), clean)
        self.assertEqual(set(self.project.iterdir()), before)
