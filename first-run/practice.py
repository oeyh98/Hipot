"""Offline, interactive repair exercise for the bundled Paper Shop files only."""

from contextlib import contextmanager
from itertools import islice
import math
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic

HERE = Path(__file__).resolve().parent
SETTINGS = "settings.js"
SHOP = {
    "package.json": b'{"name":"paper-shop","private":true,"type":"module"}\n',
    "display.js": (
        b'import { title, support } from "./settings.js";\n'
        b"export const header = { title, support };\n"
    ),
    SETTINGS: (
        b'export const title = "Paper Shop";\n'
        b"const signingKey = import.meta.env.VITE_ORDER_SIGNING_KEY;\n"
        b"export const support = import.meta.env.VITE_SUPPORT_URL;\n"
    ),
}
LIMIT = 4096
STEPS = ("첫 행동", "수정 전", "수정", "마지막 설명")
ATTEMPTS = {"1": "첫 사용", "2": "재참여", "3": "모의 실행"}
STOP = {"1": "실행 환경", "2": "결과 해석", "3": "수정 방법", "4": "시간", "5": "기타"}
RUBRIC = (
    ("범위", "검사 범위만 집계했다. 다음 단계는 같은 폴더의 소스 검사다."),
    ("근거", "공개 환경변수 이름이 서버 전용으로 의심됐다. 실제 값의 노출은 미확인이다."),
    ("조치", "서버 전용 값의 용도를 확인하고 화면에서 불필요한 참조를 제거한 뒤 재검사한다."),
    (
        "재검사",
        "같은 범위에서 이름 후보가 사라졌다. 배포 파일이나 브라우저 전달은 따로 확인해야 한다.",
    ),
)


@contextmanager
def working_in(directory):
    with scan.guard_build.folder(".") as previous:
        os.fchdir(directory)
        try:
            yield
        finally:
            os.fchdir(previous)


def snapshot(fd, *, metadata):
    with os.scandir(fd) as children:
        names = {item.name for item in islice(children, 33)}
    if len(names) > 32:
        raise ValueError
    names = {name for name in names if not name.startswith(".")}
    if names != SHOP.keys():
        raise ValueError
    result = {}
    for name in SHOP:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not scan.guard_source.regular(info) or info.st_size > LIMIT:
            raise ValueError
        if not metadata:
            result[name] = scan.guard_source.read_regular(fd, name, info, LIMIT)
    return result


class UnexpectedEdit(Exception):
    """Only removing existing lines is part of the exercise."""


def lines(raw):
    return [s.strip(b" \t") for s in raw.replace(b"\r\n", b"\n").split(b"\n") if s.strip(b" \t")]


def allowed(files):
    # Never copy arbitrary editor input to a temporary project or pass it to a scanner.
    original = iter(lines(SHOP[SETTINGS]))
    return all(files[name] == SHOP[name] for name in SHOP if name != SETTINGS) and all(
        line in original for line in lines(files[SETTINGS])
    )


def run_scan(*, metadata=False, initial=False):
    """Only pass an isolated snapshot of the three expected files to the source scanner."""
    with scan.guard_build.folder(HERE / "shop") as folder:
        files = snapshot(folder, metadata=metadata)
        if metadata:
            with working_in(folder):
                report, paths = scan.scan(metadata_only=True)
        else:
            if initial and files != SHOP:
                raise ValueError
            if not allowed(files):
                raise UnexpectedEdit
            with TemporaryDirectory(prefix="guard-practice-") as temp:
                for name, data in files.items():
                    (Path(temp) / name).write_bytes(data)
                with scan.guard_build.folder(temp) as copy, working_in(copy):
                    report, paths = scan.scan()
    if (
        {str(path) for path in paths} != SHOP.keys()
        or set(report["gaps"]) - {"tool_missing"}
        or (not metadata and report["checks"]["public_names"]["checked"] != 2)
    ):
        raise ValueError
    if initial and (report["candidates"] != 1 or report["findings"][0]["kind"] != "public_name"):
        raise ValueError
    print("\n" + "\n".join(scan.summary(report)), flush=True)
    return report, files, paths


def fixed(files):
    # A zero count alone also accepts blanking the file.
    original = lines(SHOP[SETTINGS])
    return (
        files.keys() == SHOP.keys()
        and allowed(files)
        and lines(files[SETTINGS]) == original[:1] + original[2:]
    )


def choose(prompt, options):
    while True:
        key = input(prompt + " > ").strip().lower()
        if key in options:
            return key
        print("표시된 항목으로 답해 주세요.")


def elapsed(seconds):
    if seconds is None:
        return "미기록"
    minutes, rest = divmod(math.ceil(seconds), 60)
    return f"{minutes:02d}:{rest:02d}"


class Practice:
    def __init__(self):
        self.version = "버전 미확인"
        self.attempt = "미선택"
        self.stage = "준비"
        self.start = None
        self.times = {}
        self.help = set()
        self.help_checked = False
        self.rechecks = 0
        self.locations = False
        self.rejected = 0
        self.missing = False
        self.stopped = None
        self.ratings = {}
        self.reviewer = "미평가"

    def record(self):
        self.times[self.stage] = monotonic() - self.start

    def ask(self, prompt, hint, extra=()):
        while True:
            key = choose(prompt + " · ? 도움 · q 중단", ("", "?", "q", *extra))
            if key == "q":
                why = choose("중단 이유 · 1 환경  2 해석  3 수정  4 시간  5 기타", STOP)
                self.stopped = STOP[why]
                raise StopIteration
            if key != "?":
                return key
            self.help.add(self.stage)
            print(hint)

    def explain(self, stage, question, hint):
        self.stage = stage
        print("\n" + question)
        if self.ask("말한 뒤 Enter · s 건너뛰기", hint, ("s",)) == "":
            self.record()

    def edit(self, before, paths):
        self.stage = "수정"
        print("\nshop 폴더에서 화면에 필요 없는 선언 한 줄만 지우고 저장하세요.")
        print("상점 이름과 고객센터 주소는 그대로 두세요. 프로젝트를 실행할 필요는 없어요.")
        while True:
            key = self.ask(
                "l 원본 위치 확인 · Enter 저장 후 재검사",
                "settings.js에서 주문 서명에 쓰는 설정을 읽는 줄을 제거하세요.",
                ("l",),
            )
            if key == "l":
                self.locations = True
                print("\n수정 전 결과\n" + "\n".join(scan.summary(before, paths)))
                continue
            try:
                report, files, _ = run_scan()
            except UnexpectedEdit:
                self.rejected += 1
                print("재검사 보류 · 다른 변경을 되돌리고 원본에서 한 줄만 제거해 주세요.")
                continue
            self.rechecks += 1
            self.missing |= bool(report["gaps"])
            if report["candidates"] == 0 and fixed(files):
                self.record()
                return
            if files == SHOP:
                print("아직 원본과 같아요. 저장한 파일과 실습 폴더를 확인해 주세요.")
            elif report["candidates"]:
                print("확인할 후보가 남았어요. 다시 수정할 수 있어요.")
            else:
                print("후보 수만으로 완료할 수 없어요. 다른 줄을 유지하고 한 줄만 제거해 주세요.")

    def assess(self):
        self.stage = "설명 대조"
        self.reviewer = {"1": "본인", "2": "진행자", "3": "미평가"}[
            choose("\n누가 설명을 대조하나요? 1 본인  2 진행자  3 생략", ("1", "2", "3"))
        ]
        print("\n설명과 비교해 보세요. 실습 파일에는 실제 키가 들어 있지 않아요.")
        for (label, text), stage in zip(RUBRIC, ("첫 행동", "수정 전", "수정 전", "마지막 설명")):
            print(f"• {label} · {text}")
            if stage in self.times and self.reviewer != "미평가":
                options = {"1": "일치", "2": "일부·불일치", "3": "미확인"}
                self.ratings[label] = options[
                    choose("이미 말했나요? 1 모두  2 일부·아니요  3 모름", options)
                ]
        if self.missing:
            print("Gitleaks가 없어 비밀값 검사는 미완료예요. 이름 검사 결과만 비교하세요.")
        print("실제 서비스라면 해당 값의 사용 여부와 권한도 별도로 확인해야 해요.")

    def run(self):
        print("Guard · Paper Shop 실습  |  답은 말로 설명하고 선택지만 입력하세요.")
        print(
            "범위 집계 화면부터 시간을 재요. 5분이 지나도 계속할 수 있어요. 응답을 저장하거나 보내지 않아요."
        )
        self.attempt = ATTEMPTS[choose("1 첫 사용  2 재참여·해설을 봄  3 모의 실행", ATTEMPTS)]
        print("팀 메모 · 주문 서명은 서버가 맡아요. 화면은 상점 이름과 고객센터 주소를 보여줘요.")
        report, _, _ = run_scan(metadata=True)
        self.version = report["guard_version"]
        self.start = monotonic()
        print("실습 중에는 명령을 직접 입력할 필요가 없어요. 설명을 마친 뒤 Enter로 진행하세요.")
        self.explain(
            "첫 행동",
            "지금 어디까지 확인했고 다음에 무엇을 하면 될까요?",
            "첫 두 줄과 ‘다음 행동’을 읽고 집계한 범위를 설명해 보세요.",
        )
        self.stage = "소스 검사"
        report, _, paths = run_scan(initial=True)
        self.missing = bool(report["gaps"])
        print("실습에서는 다음 편집 단계에서 l을 누르면 --locations와 같은 위치를 볼 수 있어요.")
        self.explain(
            "수정 전",
            "확인한 사실과 아직 모르는 점, 어떤 조치를 할지 동료에게 설명해 보세요.",
            "후보가 나온 이유와 마지막 줄을 읽고, 팀 메모와 대조해 보세요.",
        )
        self.edit(report, paths)
        self.explain(
            "마지막 설명",
            "수정 전후 무엇이 달라졌나요? 배포 판단에 더 필요한 근거도 설명해 보세요.",
            "어디까지 검사했는지 살펴보세요. 브라우저로 전달됐는지도 알 수 있을까요?",
        )
        self.stage = "도움 확인"
        for key, step in enumerate(STEPS, 1):
            print(key, step, end="   ")
        print()
        while True:
            value = input("외부 도움을 받은 단계 번호를 붙여서 입력하세요. 없으면 Enter > ").strip()
            if set(value) <= set("1234"):
                self.help.update(STEPS[int(c) - 1] for c in value)
                self.help_checked = True
                break
            print("1부터 4까지의 숫자만 입력하세요.")
        self.assess()

    def outcome(self):
        if self.attempt != "첫 사용":
            return "집계 제외"
        if self.stopped or not self.help_checked:
            return "중단"
        if self.reviewer != "진행자":
            return "진행자 평가 없음"
        if self.help.intersection(STEPS[:2]):
            return "설명에 도움 받음"
        if not all(stage in self.times for stage in STEPS[:2]):
            return "설명 건너뜀"
        marks = [self.ratings.get(key) for key in ("범위", "근거", "조치")]
        if any(mark in (None, "미확인") for mark in marks):
            return "대조 미완료"
        if "일부·불일치" in marks:
            return "설명 보완 필요"
        return "5분 이내" if self.times["수정 전"] <= 300 else "5분 초과"

    def summary(self):
        print(f"\n[실습 요약] Guard {self.version} · 터미널 · {self.attempt}")
        if self.stopped:
            print(f"중단 · {self.stage} · {self.stopped}")
        print("누적 시간 · " + " · ".join(f"{s} {elapsed(self.times.get(s))}" for s in STEPS))
        print("첫 사용자의 수정 전 독립 설명 목표 · " + self.outcome())
        print(
            "수정과 재검사",
            "확인" if "수정" in self.times else "미확인",
            f"· 재검사 {self.rechecks}회",
        )
        if self.rejected:
            print(f"수정 범위 밖 변경으로 재검사 보류 {self.rejected}회")
        if self.missing:
            print("Gitleaks 미설치 · 일부 미완료")
        help_steps = [step for step in STEPS if step in self.help]
        if not self.help_checked:
            help_steps.append("외부 도움 미확인")
        if self.locations:
            print("원본 위치 보기 사용")
        print("힌트·외부 도움", ", ".join(help_steps) or "없음")
        print("설명 대조", self.reviewer, *(f"· {k} {v}" for k, v in self.ratings.items()))


def main():
    exercise = Practice()
    try:
        exercise.run()
    except StopIteration:
        pass
    except (KeyboardInterrupt, EOFError):
        exercise.stopped = "입력 종료"
    except (OSError, ValueError, RuntimeError):
        exercise.stopped = "실습 환경"
        print("\n실습을 계속할 수 없어요. ZIP을 새 폴더에 풀고 원본에서 다시 시작해 주세요.")
    if exercise.attempt != "미선택":
        exercise.summary()
    return 2 if exercise.stopped else 0


if __name__ == "__main__":
    if len(sys.argv) != 1 or os.name != "posix":
        sys.exit("macOS 또는 Linux에서 python3 -I -B practice.py 로 실행해 주세요.")
    sys.path.insert(0, str(HERE / "guard/scripts"))
    try:
        import scan
    except ImportError:
        sys.exit("실습 ZIP을 새 폴더에 모두 풀고 다시 실행해 주세요.")

    sys.exit(main())
