"""Prepare a new local Guard inventory. Never generate test results or read a repository."""

import argparse
from contextlib import ExitStack
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guard_inputs import MAX_SIZE, choice, identifier, parse_json, require  # noqa: E402
from guard_project import FEATURES, FILENAME, policy_groups, read_inventory  # noqa: E402
from guard_scope import APPS, ENVIRONMENTS, read_records  # noqa: E402

OUTPUT = Path("security-reports")
BINDING = ("app", "environment", "build", "artifact")
STATES = {"used": "사용", "unused": "미사용", "unknown": "미확인"}


def answer(prompt, *, default=None):
    while True:
        value = input(prompt).strip().lower()
        if not value and default is not None:
            return default
        if value in ("y", "yes", "예", "네", "사용"):
            return "used"
        if value in ("n", "no", "아니요", "아니오", "미사용"):
            return "unused"
        print("y 또는 n으로 답하세요. 기본값은 Enter로 선택합니다.")


def alias(key, prompt):
    value = input(prompt).strip()
    require(
        re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,511}", value),
        f"{key} 별칭은 영문·숫자로 시작하고 영문·숫자·점·밑줄·하이픈만 사용하세요.",
    )
    return value


def interview():
    print("Guard 초기 설정 · 키, 주소, 실명, 계정 정보는 입력하지 마세요. 별칭만 사용합니다.")
    project = alias("project", "프로젝트 별칭 > ")
    targets = []
    while True:
        print(f"\n대상 {len(targets) + 1}번")
        app = alias("app", "앱 별칭 (customer / admin / share / widget 또는 직접 지정) > ")
        environment = choice(
            input("환경 (development / preview / staging / production) > ").strip(),
            ENVIRONMENTS,
            "환경",
        )
        number = input("빌드 번호 > ").strip()
        require(re.fullmatch(r"[1-9][0-9]{0,8}", number), "빌드 번호는 1~9자리 양의 정수입니다.")
        artifact = alias("artifact", "산출물 별칭 > ")
        print("사용은 y, 미사용은 n, 모르면 Enter를 누르세요.")
        features = {
            name: answer(f"{question} [y/n/Enter] ", default="unknown")
            for name, (_, question) in FEATURES.items()
        }
        targets.append(
            dict(
                app=app, environment=environment, build=int(number), artifact=artifact, features=features
            )
        )
        if answer("같은 프로젝트의 웹 배포 대상을 추가할까요? [y/N] ", default="unused") != "used":
            break
    return {"project": project, "targets": targets}


def encode(data):
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    if len(text.encode("utf-8")) > MAX_SIZE:
        text = json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n"
    require(len(text.encode("utf-8")) <= MAX_SIZE, "생성할 JSON이 4 MiB를 넘습니다.")
    return text


def prepare(data):
    require(
        isinstance(data, dict)
        and data.keys() == {"project", "targets"}
        and isinstance(data["targets"], list)
        and data["targets"],
        "초기 설정에 project와 한 개 이상의 targets가 필요합니다.",
    )
    project = identifier(data, "project", "초기 설정")
    multi = len(data["targets"]) > 1
    profiles, targets = [], []
    for number, row in enumerate(data["targets"], 1):
        require(isinstance(row, dict), f"대상 {number}번에 객체가 필요합니다.")
        target = dict(row)
        profile = {key: row.get(key) for key in BINDING}
        profile.update(project=project, features=target.pop("features", {}))
        if "exclusions" in target:
            profile["exclusions"] = target.pop("exclusions")
        try:
            read_inventory(profile)
        except ValueError as error:
            raise ValueError(f"대상 {number}번 · {error}") from None
        profile["features"] = {k: profile["features"].get(k, "unknown") for k in FEATURES}
        web = profile["features"]["web"]
        is_web_target = multi or web == "used" or bool(target.keys() - set(BINDING))
        require(
            not (web == "unused" and is_web_target),
            f"대상 {number}번은 웹 미사용입니다. 웹 배포 대상과 분리하세요.",
        )
        if is_web_target:
            # An empty inventory is incomplete. Never synthesize a checked file or a run.
            target.setdefault("files", [])
            targets.append(target)
        profiles.append(profile)
    deployment = {"project": project, "targets": targets}
    read_records(deployment, inventory=True)
    files = {Path(".gitignore"): "*\n"}
    if targets:
        files[Path("deployment.json")] = encode(deployment)
    lines = []
    for number, profile in enumerate(profiles, 1):
        folder = Path("apps") / str(number) if multi else Path()
        files[folder / FILENAME] = encode(profile)
        lines.append(
            f"대상 {number}번 {APPS.get(profile['app'], '앱')} · {ENVIRONMENTS[profile['environment']]} "
            f"· 빌드 {profile['build']} · {folder / FILENAME}"
        )
        features = profile["features"]
        for state, label in STATES.items():
            names = [FEATURES[k][0] for k, value in features.items() if value == state]
            if names:
                lines.append(f"  {label} · {', '.join(names)}")
        pending = [
            FEATURES[k][0]
            for k, v in features.items()
            if v == "unused" and k not in profile.get("exclusions", {})
        ]
        if pending:
            lines.append("  미사용 사유와 근거 필요 · " + ", ".join(pending))
        if targets:
            target = targets[number - 1]
            missing = [key for key in ("files", "rule_version", "source", "run") if not target.get(key)]
            if missing:
                lines.append("  deployment.json 보완 · " + ", ".join(missing))
            lines.append("  웹 검사 자료 · coverage.json과 관찰한 키의 key-policy.json")
        policies = policy_groups(features)
        if policies:
            lines.append("  준비할 승인 기준 · " + ", ".join(f"{name}-policy.json" for name in policies))
    return files, lines


def write_new(files):
    # Create each directory exclusively. Where available, anchor writes to open directories.
    anchored = (
        os.open in os.supports_dir_fd and os.mkdir in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW")
    )
    created = set()
    for relative, content in files.items():
        with ExitStack() as handles:
            parent = None
            folder = Path()
            for part in (OUTPUT / relative).parts[:-1]:
                folder /= part
                name = part if anchored else folder
                if folder not in created:
                    os.mkdir(name, 0o700, dir_fd=parent)
                    created.add(folder)
                if anchored:
                    parent = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    handles.callback(os.close, parent)
                else:
                    require(
                        not folder.is_symlink(), "초기 설정 폴더에 심볼릭 링크를 사용할 수 없습니다."
                    )
            path = relative.name if anchored else OUTPUT / relative
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=parent)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)


def main():
    parser = argparse.ArgumentParser(
        description="새 security-reports/에 검사 범위를 설정하거나 기존 자료 준비 상태를 확인합니다.",
        allow_abbrev=False,
    )
    parser.add_argument("--check-inputs", action="store_true", help="기존 설정과 증빙 파일명만 대조")
    parser.add_argument("--json", action="store_true", help="--check-inputs의 결과를 JSON으로 출력")
    parser.add_argument("--preview", action="store_true", help="파일을 만들지 않고 구성을 확인")
    parser.add_argument(
        "--stdin", action="store_true", help="질문 대신 표준 입력에서 배포 목록 JSON을 읽기"
    )
    args = parser.parse_args()
    if args.check_inputs:
        if args.preview or args.stdin:
            parser.error("--check-inputs는 초기 설정 생성·미리보기와 함께 사용할 수 없습니다.")
        from guard_prepare import check_inputs

        return check_inputs(OUTPUT, as_json=args.json)
    if args.json:
        parser.error("--json은 --check-inputs와 함께 사용하세요.")
    try:
        exists = OUTPUT.is_symlink() or OUTPUT.exists()
        if not args.preview and exists:
            raise FileExistsError
        data = (
            parse_json(sys.stdin.buffer.read(MAX_SIZE + 1), "초기 설정") if args.stdin else interview()
        )
        files, lines = prepare(data)
        if args.preview:
            print("Guard 초기 설정 미리보기 · 파일을 만들지 않았습니다.")
            if exists:
                print("현재 위치에는 security-reports 경로가 있어 새로 만들 수 없습니다.")
        else:
            write_new(files)
            print("Guard 초기 설정 완료 · security-reports/ 생성")
        print("설정 파일 · " + ", ".join(map(str, files)))
        print(*lines, sep="\n")
        print("새 폴더의 .gitignore는 그 안의 자료를 Git 추적에서 기본 제외합니다.")
        print("검사 결과와 승인 기준은 생성하지 않습니다.")
        if not args.preview:
            print("init 준비로 필요한 자료를 확인하고 review로 제출한 내용을 검토하세요.")
        return 0
    except FileExistsError:
        message = "security-reports 경로가 이미 있습니다. 덮어쓰지 않습니다. 기존 자료를 검토하거나 새 작업 폴더에서 시작하세요."
    except (KeyboardInterrupt, EOFError):
        message = "답변을 마치기 전에 입력이 종료됐습니다. 설정 파일을 확인하세요."
    except (OSError, UnicodeError):
        message = "입출력 오류입니다. 폴더 권한과 생성 도중 남은 파일을 확인하세요."
    except ValueError as error:
        message = str(error)
    print(f"초기 설정 중단 — {message}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
