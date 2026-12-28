"""Synthetic terminal interactions only. Never count these as human observations."""

from contextlib import ExitStack, redirect_stdout
from io import BytesIO, StringIO
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "hipot/scripts")]
import practice as app  # noqa: E402
import repair  # noqa: E402
import scan  # noqa: E402

CORRECT = (
    b'export const title = "Paper Shop";\n'
    b"export const support = import.meta.env.VITE_SUPPORT_URL;\n"
)
MATCH = ["2", "1", "1", "1", "1"]


class Exercise(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(TemporaryDirectory(prefix="연습용 폴더 ")))
        self.shop = self.root / "shop"
        self.shop.mkdir()
        for name, raw in app.SHOP.items():
            (self.shop / name).write_bytes(raw)
        self.source = self.shop / "settings.js"
        stack.enter_context(patch.object(app, "scan", scan, create=True))
        stack.enter_context(patch.object(app, "HERE", self.root))
        stack.enter_context(patch.object(scan, "executable", return_value=None))

    def session(self, *steps, status=0, clock=None):
        responses = iter(steps)
        output = StringIO()
        cwd = Path.cwd()

        def reply(prompt):
            value = next(responses, None)
            if value is None:
                raise EOFError
            if isinstance(value, bytes):
                self.assertIn("저장 후 재검사", prompt)
                self.source.write_bytes(value)
                return ""
            return value

        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(output))
            stack.enter_context(patch("builtins.input", reply))
            if clock:
                stack.enter_context(patch.object(app, "monotonic", side_effect=clock))
            self.assertEqual(app.main(), status, output.getvalue())
        self.assertEqual(Path.cwd(), cwd)
        self.assertEqual(list(responses), [])
        screen, summary = output.getvalue().split("[실습 요약]")
        self.assertNotIn("settings.js", summary)
        self.assertNotIn("VITE_", output.getvalue())
        self.assertNotIn(str(self.root), output.getvalue())
        return screen, summary

    def test_observed_at_boundary_and_late_edit(self):
        screen, result = self.session(
            "1", "", "", "l", CORRECT, "", "", *MATCH, clock=[10, 11, 310, 365, 380]
        )
        self.assertIn("수정 전 05:00 · 수정 05:55 · 마지막 설명 06:10", result)
        self.assertIn("독립 설명 목표 · 5분 이내", result)
        self.assertIn("재검사 1회", result)
        self.assertIn("Gitleaks 미설치 · 일부 미완료", result)
        self.assertIn("원본 위치 보기 사용", result)
        self.assertIn("힌트·외부 도움 없음", result)
        self.assertNotIn("settings.js", screen.split("수정 전 결과")[0])
        self.assertIn('"settings.js" · 2행', screen)
        self.assertIn("후보 0건", screen)
        self.assertEqual(self.source.read_bytes(), CORRECT)

    def test_time_does_not_round_down(self):
        _, result = self.session(
            "1", "", "", CORRECT, "", "3", *MATCH, clock=[0, 20, 300.001, 325, 350]
        )
        self.assertIn("수정 전 05:01", result)
        self.assertIn("5분 초과", result)
        self.assertIn("힌트·외부 도움 수정", result)

    def test_assessment_requirements(self):
        for user, help_steps, marks, label in [
            ("1", "", ["1", *MATCH[1:]], "진행자 평가 없음"),
            ("1", "", ["3"], "진행자 평가 없음"),
            ("1", "12", MATCH, "설명에 도움 받음"),
            ("1", "", ["2", "1", "3", "1", "1"], "대조 미완료"),
            ("1", "", ["2", "1", "1", "2", "1"], "설명 보완 필요"),
            ("2", "", MATCH, "집계 제외"),
            ("3", "", MATCH, "집계 제외"),
        ]:
            with self.subTest(label=label):
                self.source.write_bytes(app.SHOP["settings.js"])
                _, result = self.session(user, "", "", CORRECT, "", help_steps, *marks)
                self.assertIn("독립 설명 목표 · " + label, result)
                self.assertNotIn("5분 이내", result)

    def test_skipped_explanations_are_not_rated(self):
        _, result = self.session("1", "s", "s", CORRECT, "s", "", "2")
        self.assertIn("첫 행동 미기록", result)
        self.assertIn("설명 건너뜀", result)
        self.assertNotIn("일치", result)
        self.assertIn("수정과 재검사 확인", result)

    def test_wrong_edits_and_cached_location(self):
        with patch.object(scan, "scan", wraps=scan.scan) as calls:
            screen, result = self.session(
                "1",
                "?",
                "",
                "",
                "l",
                "l",
                "",
                b"",
                b"unexpected_private_data",
                CORRECT,
                "",
                "",
                *MATCH,
            )
        self.assertEqual(calls.call_count, 5)  # Scope, original, unchanged, empty, corrected.
        self.assertNotIn("unexpected_private_data", screen)
        self.assertIn("후보 수만으로 완료할 수 없어요", screen)
        self.assertIn("재검사 보류 1회", result)
        self.assertIn("재검사 3회", result)
        self.assertIn("설명에 도움 받음", result)

    def test_no_source_read_before_first_action(self):
        with patch.object(scan.hipot_source, "read_regular", side_effect=AssertionError):
            screen, result = self.session("1", "q", "2", status=2)
        self.assertIn("보안 검사 미실시", screen)
        self.assertNotIn("후보", screen)
        self.assertIn("중단 · 첫 행동 · 결과 해석", result)

    def test_interrupted_after_edit(self):
        _, result = self.session("1", "", "", CORRECT, status=2)
        self.assertIn("중단 · 마지막 설명 · 입력 종료", result)
        self.assertIn("외부 도움 미확인", result)
        self.assertIn("수정과 재검사 확인", result)
        self.assertNotIn("5분 이내", result)

    def test_pre_solved_copy(self):
        self.source.write_bytes(CORRECT)
        _, result = self.session("1", "", status=2)
        self.assertIn("중단 · 소스 검사 · 실습 환경", result)
        self.assertIn("수정과 재검사 미확인", result)

    def test_extra_files_and_links(self):
        (self.shop / "extra.js").write_bytes(b"")
        _, result = self.session("1", status=2)
        self.assertIn("중단 · 준비 · 실습 환경", result)
        self.shop.rename(self.root / "original")
        self.shop.symlink_to(self.root / "original")
        with self.assertRaises(OSError):
            app.run_scan()

    def test_hard_link_and_edited_input_never_reach_scanner(self):
        with patch.object(app, "TemporaryDirectory", side_effect=AssertionError):
            self.source.write_bytes(CORRECT.replace(b"VITE_SUPPORT_URL", b"other"))
            with self.assertRaises(app.UnexpectedEdit):
                app.run_scan()
            os.link(self.source, self.root / "linked")
            with self.assertRaises(ValueError):
                app.run_scan()

    def test_correct_fix_preserves_required_lines(self):
        for value in [b"", CORRECT.splitlines()[0], CORRECT * 2, CORRECT.replace(b"title", b"x")]:
            self.assertFalse(app.fixed({**app.SHOP, "settings.js": value}))
        self.assertTrue(app.fixed({**app.SHOP, "settings.js": CORRECT.replace(b"\n", b"\r\n\n")}))
        self.assertFalse(app.fixed({**app.SHOP, "settings.js": CORRECT, "display.js": b""}))

    def test_tool_failure_is_not_a_success(self):
        with (
            patch.object(scan, "executable", return_value="unused"),
            patch.object(scan, "gitleaks", side_effect=ValueError),
        ):
            _, result = self.session("1", "", status=2)
        self.assertIn("중단 · 소스 검사", result)
        self.assertNotIn("5분 이내", result)


class Package(unittest.TestCase):
    def test_packaged_program(self):
        files = repair.contents()
        data = repair.build(files)
        repair.verify(data, files)
        self.assertFalse(any(p.startswith(("after/", "before/")) for p in files))
        with ZipFile(BytesIO(data)) as package, TemporaryDirectory(prefix="실습 ") as tmp:
            package.extractall(tmp)
            run = subprocess.run(
                [sys.executable, "-I", "-B", "practice.py"],
                cwd=tmp,
                input="3\n\n\nl\nq\n4\n",
                text=True,
                capture_output=True,
                timeout=40,
            )
            self.assertEqual(run.returncode, 2, run.stdout)
            self.assertFalse(run.stderr)
            self.assertIn('"settings.js" · 2행', run.stdout)
            self.assertIn("중단 · 수정 · 시간", run.stdout)
            self.assertIn("모의 실행", run.stdout)
            self.assertEqual(
                {
                    str(p.relative_to(tmp)): p.read_bytes()
                    for p in Path(tmp).rglob("*")
                    if p.is_file()
                },
                files,
            )


if __name__ == "__main__":
    unittest.main()
