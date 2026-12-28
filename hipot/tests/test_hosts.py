"""Check that both clients can run the documented commands from any work folder."""

import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]


def review_commands():
    """Exercise the documented options with both storage modes."""
    skill = ROOT / "skills" / "review"
    doc = (skill / "SKILL.md").read_text(encoding="utf-8")
    demos = (skill / "references" / "demos.md").read_text(encoding="utf-8")
    base, = re.findall(r"^python3 .+$", doc, re.MULTILINE)
    options = re.findall(r"^\| [^|]+ \| `(--[^`]+)` \|", doc + demos, re.MULTILINE)
    yield base
    for option in options:
        yield f"{base} {option}"


class HostTests(unittest.TestCase):
    def test_host_metadata(self):
        codex = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        claude = json.loads((ROOT / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(codex["name"], "hipot")
        market = ROOT.parent / ".agents/plugins/marketplace.json"
        if market.exists():
            manifest = json.loads(market.read_text(encoding="utf-8"))
            self.assertEqual(manifest["name"], "hipot-local")
            plugin, = manifest["plugins"]
            self.assertEqual(plugin["name"], "hipot")
            self.assertEqual(plugin["source"]["path"], "./hipot")
        for key in ("name", "version", "description"):
            self.assertEqual(codex[key], claude[key])
        for name in ("init", "lab", "gitleaks", "scan"):
            skill = ROOT / "skills" / name
            self.assertIn(
                "disable-model-invocation: true", (skill / "SKILL.md").read_text(encoding="utf-8")
            )
            self.assertIn(
                "allow_implicit_invocation: false",
                (skill / "agents/openai.yaml").read_text(encoding="utf-8"),
            )

    def test_scan_skill_runs_in_project_and_never_requests_paths(self):
        doc = (ROOT / "skills/scan/SKILL.md").read_text(encoding="utf-8")
        lines = re.findall(r"^python3 .+$", doc, re.MULTILINE)
        run, preview, build, plan, demo, browser, browser_plan, browser_demo = lines[:8]
        parallel, parallel_plan, parallel_demo = lines[8:11]
        egress, egress_plan, egress_demo, scope = lines[11:]
        self.assertEqual(shlex.split(run), ["python3", "-I", "-B", "<HIPOT>/scripts/scan.py"])
        self.assertEqual(preview, run + " --preview")
        self.assertEqual(build, run + " --build")
        self.assertEqual(plan, build + " --preview")
        self.assertEqual(demo, run + " --demo-build")
        self.assertEqual(browser, run + " --browser")
        self.assertEqual(browser_plan, browser + " --preview")
        self.assertEqual(browser_demo, run + " --demo-browser")
        self.assertEqual(parallel, run + " --parallel")
        self.assertEqual(parallel_plan, parallel + " --preview")
        self.assertEqual(parallel_demo, run + " --demo-parallel")
        self.assertEqual(egress, run + " --egress")
        self.assertEqual(egress_plan, egress + " --preview")
        self.assertEqual(egress_demo, run + " --demo-egress")
        self.assertEqual(scope, run + " --metadata-only")
        self.assertTrue(all("--list-roots" not in line for line in lines))
        with TemporaryDirectory(prefix="hipot scan ") as folder:
            work = Path(folder)
            (work / "package.json").write_text('{"dependencies":{"next":"*"}}')
            (work / "private-marker.js").write_text("process.env.NEXT_PUBLIC_TEST_SIGNING_KEY")
            (work / "private-marker").mkdir()
            (work / "private-marker/package.json").write_text("{}")
            for command in (run, preview, scope):
                args = [p.replace("<HIPOT>", str(ROOT)) for p in shlex.split(command)[1:]]
                p = subprocess.run(
                    [sys.executable, *args], cwd=work, capture_output=True, text=True, timeout=20
                )
                self.assertFalse(p.stderr)
                self.assertNotIn("private-marker", p.stdout)
                self.assertNotIn("NEXT_PUBLIC", p.stdout)
                if command == scope:
                    self.assertEqual(p.returncode, 0)
                    self.assertIn("보안 검사 미실시", p.stdout)
                    self.assertIn("하위 폴더 · 확인한 범위 1곳", p.stdout)
                    self.assertNotIn("Next.js", p.stdout)
                    continue
                self.assertIn("Next.js", p.stdout)
                if command == preview:
                    self.assertEqual(p.returncode, 0)
                    self.assertIn("검사를 실행하지 않았습니다", p.stdout)
                else:
                    self.assertIn(p.returncode, (1, 2))
                    self.assertIn("1행 · 공개 환경변수", p.stdout)
            self.assertEqual(len(list(work.iterdir())), 3)

    def test_init_skill_example_can_preview_create_and_review(self):
        doc = (ROOT / "skills/init/SKILL.md").read_text(encoding="utf-8")
        prepare, preview, review = re.findall(r"^```sh\n(.*?)\n```", doc, re.MULTILINE | re.DOTALL)
        self.assertEqual(
            shlex.split(prepare),
            ["python3", "-I", "-B", "<HIPOT>/scripts/initialize.py", "--check-inputs"],
        )
        command, example = preview.split(" <<'HIPOT_INIT'\n")
        data, terminator = example.splitlines()
        self.assertEqual(terminator, "HIPOT_INIT")
        self.assertEqual(
            shlex.split(command),
            ["python3", "-I", "-B", "<HIPOT>/scripts/initialize.py", "--stdin", "--preview"],
        )
        with TemporaryDirectory(prefix="hipot init ") as temp:

            def run(line):
                args = [arg.replace("<HIPOT>", str(ROOT)) for arg in shlex.split(line)[1:]]
                return subprocess.check_output(
                    [sys.executable, *args], input=data, cwd=temp, text=True, timeout=10
                )

            self.assertIn("미리보기", run(command))
            self.assertFalse(list(Path(temp).iterdir()))
            self.assertIn("초기 설정 완료", run(command.replace(" --preview", "")))
            args = shlex.split(prepare.replace("<HIPOT>", str(ROOT)))[1:]
            result = subprocess.run(
                [sys.executable, *args], cwd=temp, capture_output=True, text=True, timeout=10
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("배포 파일 목록(files)", result.stdout)
            self.assertIn("account-junit.xml", result.stdout)
            self.assertIn("12개 영역", run(review))

    def test_gitleaks_skill_commands_accept_only_redacted_input(self):
        doc = (ROOT / "skills/gitleaks/SKILL.md").read_text(encoding="utf-8")
        convert, review = re.findall(r"^python3 .+$", doc, re.MULTILINE)
        with TemporaryDirectory(prefix="hipot local ") as temp:
            folder = Path(temp) / "security-reports"
            folder.mkdir()
            for original in (ROOT / "examples/scanner").glob("*.json"):
                (folder / original.name).write_bytes(original.read_bytes())
            raw = Path(temp) / "local report.json"
            raw.write_text(
                json.dumps([dict(Secret="REDACTED", RuleID="toy", File="test.js", StartLine=1)])
            )

            def run(line):
                args = [
                    arg.replace("<HIPOT>", str(ROOT)).replace("<REPORT>", str(raw))
                    for arg in shlex.split(line)[1:]
                ]
                return subprocess.check_output([sys.executable, *args], cwd=temp, text=True, timeout=10)

            self.assertIn("미리보기", run(convert))
            self.assertFalse((folder / "gitleaks").exists())
            self.assertIn("변환 완료", run(convert.replace(" --preview", "")))
            self.assertIn("배포 차단", run(review))

    def test_review_completion_and_account_ci_status_are_distinct(self):
        commands = list(review_commands())
        for flag in ("", " --ci-accounts"):
            command = f'python3 -I -B "<HIPOT>/scripts/review.py"{flag}'
            self.assertIn(command, commands)
            args = shlex.split(command.replace("<HIPOT>", str(ROOT)))[1:]
            for case, code, decision in (
                ("project", 0, "프로젝트 검사 범위 · 조치 필요"),
                ("ci", 1, "보호 조치 수정 필요"),
                ("multi", 3, "배포 차단"),
            ):
                with self.subTest(case=case, flag=flag), TemporaryDirectory() as tmp:
                    shutil.copytree(ROOT / "examples" / case, Path(tmp) / "security-reports")
                    run = subprocess.run(
                        [sys.executable, *args], cwd=tmp, capture_output=True, text=True, timeout=20
                    )
                    self.assertEqual(run.returncode, code if flag else 0, run.stdout[:300])
                    self.assertFalse(run.stderr)
                    self.assertIn(decision, run.stdout.splitlines()[0])
                    if flag:
                        self.assertIn(f"종료 코드 {code}", run.stdout)
                    else:
                        self.assertNotIn("CI 계정 회귀 검사", run.stdout)

    def test_shared_commands(self):
        with TemporaryDirectory(prefix="hipot work ") as temp:
            work = Path(temp)
            inputs = work / "security-reports"
            inputs.mkdir()
            (inputs / "external.json").write_text("[]", encoding="utf-8")
            multiple = work / "multi" / "security-reports"
            multiple.mkdir(parents=True)
            (multiple / "deployment.json").write_bytes((ROOT / "examples/deployment.json").read_bytes())
            ci = work / "ci" / "security-reports"
            ci.mkdir(parents=True)
            for file in ("account-policy.json", "account-checks.json"):
                (ci / file).write_bytes((ROOT / "examples/project" / file).read_bytes())
            baseline = work / "baseline"
            subprocess.check_output(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(ROOT / "scripts/review.py"),
                    str(ROOT / "examples/history/first"),
                    "--save-to",
                    str(baseline),
                ],
                cwd=work,
                timeout=10,
            )
            (previous,) = baseline.glob("review-*/ledger.json")
            subprocess.check_output(
                [sys.executable, "-I", "-B", ROOT / "scripts/review.py", "--benchmark",
                 "--save-to", baseline],
                cwd=work, text=True, timeout=10,
            )
            (benchmark,) = baseline.glob("benchmark-*/benchmark.json")
            lab = (ROOT / "skills/lab/SKILL.md").read_text(encoding="utf-8")
            lab_commands = re.findall(r"^python3 .+$", lab, re.MULTILINE)
            self.assertEqual(len(lab_commands), 1)
            base_commands = list(review_commands())
            self.assertEqual(len(base_commands), len(set(base_commands)))
            flags = {shlex.split(c)[4] for c in base_commands if " --demo" in c}
            help_text = subprocess.check_output(
                [sys.executable, "-I", "-B", ROOT / "scripts/review.py", "--help"], text=True
            )
            self.assertEqual(flags, set(re.findall(r"--demo(?:-[a-z]+)?\b", help_text)))
            for required in (
                "--previous", "--ci-accounts", "--apps", "--benchmark-baseline", "--evaluate"
            ):
                self.assertTrue(any(required in shlex.split(c) for c in base_commands), required)
            review = base_commands + [c + ' --save-to "<DATA>"' for c in base_commands]
            for name, commands in (("lab", lab_commands), ("review", review)):
                for command in commands:
                    with self.subTest(command=command):
                        parts = shlex.split(command)
                        self.assertEqual(
                            parts[:4], ["python3", "-I", "-B", "<HIPOT>/scripts/review.py"]
                        )
                        args = [
                            p.replace("<HIPOT>", str(ROOT))
                            .replace("<DATA>", str(work / "data"))
                            .replace("<PREVIOUS>", str(previous))
                            .replace("<BASELINE>", str(benchmark))
                            for p in parts[1:]
                        ]
                        cwd = multiple.parent if "--apps" in args else work
                        if "--ci-accounts" in args or "--previous" in args:
                            cwd = ci.parent
                        output = subprocess.check_output(
                            [sys.executable, *args],
                            cwd=cwd,
                            text=True,
                            timeout=10,
                        )
                        if name == "lab":
                            self.assertIn("소속별 조회 — 재검증 통과", output)
                            self.assertIn("신규 회원 2명 · 기존 고객사 관리자 2명", output)
                            self.assertEqual(output.count("가입 통과"), 2)
                            self.assertEqual(output.count("로그인 통과"), 4)
                            self.assertEqual(output.count("견적서 차단"), 4)
                            self.assertEqual(output.count("견적서 허용"), 4)
                        elif "--benchmark" in args:
                            self.assertIn("솔빛", output)
                            self.assertIn("기대 판정 불일치 0건", output)
                            self.assertIn("미검사율 25% (12/48)", output)
                            self.assertIn("나머지 영역 264건 중 불일치 0건", output)
                            if "--benchmark-baseline" in args:
                                self.assertIn("계속 일치 336건", output)
                            self.assertNotIn("일치 72/72", output)
                        elif "--evaluate" in args:
                            self.assertIn("[hipot 자체 평가 · 가상 기록]", output)
                            self.assertIn("일치 72/72 · 불일치 0", output)
                            self.assertNotIn("전체 범위 미확정", output)
                        elif "--demo-invite" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("거절 뒤 1건 생성", output)
                            self.assertIn("승인 뒤 2건 생성", output)
                            self.assertIn("판정 가능 11/12건", output)
                            self.assertIn("가입·접근 권한 부여 여부 미확인", output)
                        elif "--demo-accounts" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("B사 관리자의 A사 견적서 접근을 차단하세요.", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--demo-sharing" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("공유 철회 시 미리보기의 공유 권한도 회수하세요.", output)
                            self.assertIn("OAuth 해제 후 접근 차단 실패", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--demo-grants" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("신규 권한 2건 · 감사 기록 일치", output)
                            self.assertIn("누락된 시험 권한 2번 · 두 권한의 차이 · 고객사", output)
                            self.assertIn("경보 4초 · 담당자 수신 42초 · 담당자 수신 기한 초과", output)
                            self.assertNotIn("company-a", output)
                        elif "--demo-restoration" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("파일 1번 · 미승인 열람자 포함", output)
                            self.assertIn("파일 1번 · 승인 열람자 누락", output)
                            self.assertIn("링크 2번 · 미리보기 복원 후 열람 허용", output)
                            self.assertIn("링크 1번 · 다운로드본 복원 후 정상 열람 차단", output)
                        elif "--demo-suspension" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("중지 대상 링크 2개 · 전체 차단 1개 · 열람 가능 1개", output)
                            self.assertIn("링크 2번 · 미리보기 중지 후 열람 허용", output)
                            self.assertIn("링크 3번 · 원본 정상 열람 차단", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-downloads" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("시험 시작 65초 후 최초 초과 · 전송 3회 · 파일 1개", output)
                            self.assertIn("시험 시작 70초 후 최초 초과 · 전송 4회 · 파일 3개", output)
                            self.assertIn("경보 5초 · 담당자 수신 42초 · 담당자 수신 기한 초과", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-purposes" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("이메일 · 승인 번호 미확인 · 전달 확인", output)
                            self.assertIn("승인 목적 연락 · 검토 목적 이용 분석", output)
                            self.assertIn("전화번호 · 불필요한 필드 허용 · 이번 응답 미포함", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-exposure" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("전체 경로 중복 제거 9명", output)
                            self.assertIn("API 응답 · 기존 노출 필드 1개 제거 · 필수 필드 유지", output)
                            self.assertIn("분석 이벤트 · 기존 노출 필드 1개 잔존", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-noise" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("누적 최대 100행 · 기준과 같음", output)
                            self.assertIn("오경보 확인 · 경보 발생 24초 · 담당자 수신 26초", output)
                            self.assertIn("담당자 수신 관찰 49초 · 기한 전 종료", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-volume" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("시험 시작 65초 후 최초 초과 · 4건 합계 120행", output)
                            self.assertIn("기한 30초 · 경보 5초 · 담당자 수신 42초", output)
                            self.assertIn("담당자 수신 기한 초과", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-exports" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("관리자 101행 요청 거부 기록 · 파일 발급 · 1행 전달", output)
                            self.assertIn("회원 1행 요청 거부(권한 없음)", output)
                            self.assertIn("웹 키는 미검사", output)
                        elif "--demo-admin" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn(
                                "다중 인증 미충족 상태에서 관리자 세션 발급·관리자 기능 접근 허용",
                                output,
                            )
                            self.assertIn(
                                "통합 로그인 미충족 시 관리자 세션과 기능 접근 차단 확인", output
                            )
                        elif "--demo-sessions" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("대상 3건 · 차단 3건 · 접근 허용 0건", output)
                            self.assertIn("기기 2번 · 세션 2번 접근 허용", output)
                            self.assertIn("승인 후 새 세션으로 로그인과 정상 접근 성공", output)
                        elif "--demo-revocation" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("취소 기록과 재사용 차단 확인", output)
                            self.assertIn("대상 2번 회수 후 접근 허용", output)
                            self.assertIn("별도 권한으로 회수 전후 접근 성공", output)
                        elif "--demo-recovery" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("시험 로그 발행 155초 · 수집 확인 158초", output)
                            self.assertIn("누락 4건 · 보충 3건 · 잔여 1건", output)
                            self.assertIn("복구 가능 여부 미확인", output)
                        elif "--demo-alerts" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("담당자 수신 22초", output)
                            self.assertIn("담당자 수신 94초 · 담당자 수신 기한 초과", output)
                            self.assertIn("담당자 수신 관찰 150초 · 기한 전 종료", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--demo-operations" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("미승인 권한 1건", output)
                            self.assertIn("이미지 2번 종류·버전 불일치", output)
                            self.assertIn("고객사 시간당 발급 한도 초과", output)
                            self.assertIn("알림 수신 기한 초과", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--apps" in args:
                            self.assertIn("기능 목록 연결 0/3", output)
                            self.assertNotIn("[가상 예시]", output)
                        elif "--demo-history" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn(
                                "재발 1건 · 신규 발견 1건 · 지속 1건 · 확인 필요 1건 · 해결 1건", output
                            )
                            self.assertIn("빌드 41 → 42", output)
                        elif "--previous" in args:
                            self.assertIn("이전 검사와 비교", output)
                            self.assertIn("해결 1건", output)
                        elif "--ci-accounts" in args:
                            self.assertIn(
                                "CI 계정 회귀 검사 · 앱·환경 1개 · 기준 충족 · 종료 코드 0", output
                            )
                        elif "--demo-ci" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("account-junit.xml · 계정 시험 4건", output)
                            self.assertIn("JUnit 시험 오류", output)
                            self.assertIn("JUnit 미실시", output)
                            self.assertIn("B사 관리자의 A사 견적서 접근을 차단하세요.", output)
                        elif "--demo-gitleaks" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("Gitleaks 보고서 2번", output)
                            self.assertIn("배포 파일(지연 로딩 청크)", output)
                            self.assertIn("키 1번 · 보류", output)
                            self.assertIn("키 2번 · 차단", output)
                            self.assertIn("키 3번 · 설정 권한은 승인 범위 내 · 공개용", output)
                        elif "--demo-apps" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("기능 목록 연결 2/4 · 웹 파일 확인 2/4", output)
                            self.assertIn("관리자 웹 · 운영 · 빌드 42 · 배포 차단", output)
                            self.assertIn("위젯 · 운영 · 빌드 42 · 기능 목록 누락", output)
                            self.assertIn("빌드 불일치 (제출 빌드 41)", output)
                        elif "--demo-project" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn(
                                "12개 영역 · 조치 2 · 확인 필요 7 · 기준 충족 2 · 적용 제외 1", output
                            )
                            self.assertIn("01 비밀키·자격증명 · 미검사", output)
                            self.assertIn("02 인증·세션 · 보호 조치 수정", output)
                            self.assertIn("03 권한·고객사 격리 · 제출 기준 충족", output)
                            self.assertIn("11 AI·에이전트 · 사용 여부 확인 필요", output)
                        elif "--demo-ai" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("모델 입력에 타사 문서 1건", output)
                            self.assertIn("최종 답변 범위 일치", output)
                            self.assertIn("요약 요청 · 차단 1건 · 발송 0건", output)
                            self.assertIn("발송 수신자 불일치", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--demo-document" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("계정 회수 후 기존 세션 차단 실패", output)
                            self.assertIn("분석 이벤트 · 미승인 필드", output)
                            self.assertNotIn("배포 보류", output)
                        elif "--demo-impact" in args:
                            self.assertIn("앱·환경 2곳에서 같은 키 확인", output)
                            self.assertIn("읽기만 승인 · 쓰기 권한 초과 1건", output)
                            self.assertIn("실제 변경 여부는 미확인", output)
                            self.assertIn("노출 키 폐기", output)
                        elif "--demo-fix" in args:
                            self.assertIn("[가상 예시]", output)
                            self.assertIn("수정 배포 가능 · 기존 사고 미종결", output)
                            self.assertIn("노출 키 폐기", output)
                        elif "--demo" in args:
                            self.assertIn("검토 4건", output)
                            self.assertIn("배포 보류 · 웹 3개 중 2개 확인", output)
                            self.assertIn("공유 페이지", output)
                            self.assertIn("승인 범위를 넘는 권한(작업)", output)
                            self.assertIn("공개 자료 열람 기록만 확인", output)
                        else:
                            self.assertIn("외부 감사 0건", output)
                            self.assertIn("전체 범위 미확정", output)
            for file in ("report.html", "ledger.json", "report.csv"):
                self.assertEqual(len(list((work / "data").glob("review-*/" + file))), 32)
            for file in ("evaluation.html", "evaluation.json", "evaluation.csv"):
                self.assertEqual(len(list((work / "data").glob("evaluation-*/" + file))), 1)
            for file in ("benchmark.html", "benchmark.json", "benchmark.csv"):
                self.assertEqual(len(list((work / "data").glob("benchmark-*/" + file))), 2)
