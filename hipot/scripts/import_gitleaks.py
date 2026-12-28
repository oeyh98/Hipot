"""Reduce one redacted local Gitleaks JSON array to aliases and row numbers only."""

import argparse
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hipot_gitleaks import BINDING, CI, SURFACES, validate_scan  # noqa: E402
from hipot_inputs import MAX_SIZE, load, parse_json, positive_number, require  # noqa: E402
from hipot_scope import read_records  # noqa: E402
from hipot_web import read_policies  # noqa: E402

ROOT = Path("security-reports")


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes invalid values. Arguments may have been pasted by mistake.
        self.print_usage(sys.stderr)
        self.exit(2, "변환 중단 — 옵션과 값의 개수를 확인하세요. 사용법은 --help로 확인하세요.\n")


def number(value, label):
    require(re.fullmatch(r"[1-9][0-9]{0,8}", value), f"{label}에 1~9자리 양의 정수가 필요합니다.")
    return int(value)


def read_hits(path):
    if path is None:
        data = parse_json(sys.stdin.buffer.read(MAX_SIZE + 1), "Gitleaks 보고서")
    else:
        require(
            path.is_absolute() and path.suffix.lower() == ".json",
            "JSON 보고서의 절대 경로가 필요합니다.",
        )
        try:
            data = load(path)
        except ValueError:
            raise ValueError("보고서가 4 MiB 이하의 일반 UTF-8 JSON 파일인지 확인하세요.") from None
        require(data is not None, "지정한 보고서가 없습니다.")
    require(isinstance(data, list), "Gitleaks JSON 배열이 필요합니다.")
    for n, row in enumerate(data, 1):
        where = f"Gitleaks 발견 {n}번"
        require(
            isinstance(row, dict) and row.get("Secret") == "REDACTED",
            f"{where} · 완전히 가린 보고서만 받습니다. --redact=100 설정을 확인하세요.",
        )
        require(
            all(isinstance(row.get(k), str) and row[k].strip() for k in ("File", "RuleID")),
            f"{where} · 파일과 규칙 정보가 필요합니다.",
        )
        positive_number(row.get("StartLine"), where)
        require(
            not row.get("Commit"), f"{where} · 이력 보고서는 현재 소스·빌드 자료로 사용할 수 없습니다."
        )
    # No scanner-provided data is copied, including paths, context, fingerprints or line numbers.
    return [{} for _ in data]


def link(hits, pairs, key, aliases):
    for first, second in pairs:
        row = number(first, "발견 번호")
        index = number(second, "목록 번호")
        require(row <= len(hits) and index <= len(aliases), "보고서와 목록의 행 번호를 확인하세요.")
        hit = hits[row - 1]
        require(key not in hit, f"발견 {row}번의 연결이 중복됐습니다.")
        hit[key] = aliases[index - 1]


def convert(args):
    scan = dict(zip(BINDING, args.target))
    scan["build"] = number(scan["build"], "빌드")
    scan["surface"] = args.surface
    if args.ci:
        scan.update(zip(CI, args.ci))
        scan["rule_version"] = number(scan["rule_version"], "검사 기준")
    scan["hits"] = read_hits(args.input)
    validate_scan(scan)
    if args.key:
        owner, policies = read_policies(load(ROOT / "key-policy.json"))
        require(owner == scan["project"], "같은 프로젝트의 key-policy.json이 필요합니다.")
        link(scan["hits"], args.key, "ref", list(policies))
    if args.file:
        require(args.surface == "build", "빌드 보고서에만 --file을 사용할 수 있습니다.")
        project, targets = read_records(load(ROOT / "deployment.json"), inventory=True)
        matches = [
            target
            for target in targets
            if all(target.get(k) == scan[k] for k in BINDING if k != "project")
        ]
        require(
            project == scan["project"] and len(matches) == 1,
            "같은 프로젝트·앱·환경·빌드·산출물의 deployment.json이 필요합니다.",
        )
        link(scan["hits"], args.file, "file", [item["id"] for item in matches[0]["files"]])
    return scan


def write_scan(report, scan):
    text = json.dumps(scan, ensure_ascii=False, separators=(",", ":")) + "\n"
    require(len(text.encode("utf-8")) <= MAX_SIZE, "변환 결과가 4 MiB를 넘습니다.")
    require(ROOT.is_dir(), "먼저 hipot init으로 security-reports 폴더를 준비하세요.")
    folder = ROOT / "gitleaks"
    folder.mkdir(mode=0o700, exist_ok=True)
    require(not folder.is_symlink() and folder.is_dir(), "gitleaks 일반 폴더가 필요합니다.")
    with open(
        folder / f"{report}.json", "x", encoding="utf-8", opener=lambda p, f: os.open(p, f, 0o600)
    ) as stream:
        stream.write(text)


def main():
    parser = Parser(
        description="가린 Gitleaks JSON 한 건을 표준 입력이나 지정 파일에서 받아 로컬 검토에 연결합니다.",
        allow_abbrev=False,
    )
    parser.add_argument("--report", required=True, help="새 보고서 번호")
    parser.add_argument("--input", type=Path, help="가린 JSON 보고서 절대 경로. 생략 시 표준 입력")
    parser.add_argument("--surface", required=True, choices=SURFACES, help="소스 또는 빌드")
    parser.add_argument("--target", required=True, nargs=5, metavar=tuple(k.upper() for k in BINDING))
    parser.add_argument(
        "--ci",
        nargs=3,
        metavar=("SOURCE", "RUN", "RULE_VERSION"),
        help="별도 확인한 실행 정보. 생략하면 보류",
    )
    parser.add_argument(
        "--key",
        nargs=2,
        action="append",
        default=[],
        metavar=("HIT", "KEY"),
        help="발견 번호와 소유자 목록 행 번호",
    )
    parser.add_argument(
        "--file",
        nargs=2,
        action="append",
        default=[],
        metavar=("HIT", "FILE"),
        help="발견 번호와 해당 앱의 배포 파일 행 번호",
    )
    parser.add_argument("--preview", action="store_true", help="저장 없이 확인")
    args = parser.parse_args()
    try:
        require(not ROOT.is_symlink(), "security-reports 심볼릭 링크는 지원하지 않습니다.")
        report = number(args.report, "보고서 번호")
        scan = convert(args)
        if args.preview:
            print("변환 미리보기 · 파일을 만들지 않았습니다.")
        else:
            write_scan(report, scan)
            print(f"변환 완료 · security-reports/gitleaks/{report}.json")
        print(
            f"Gitleaks 보고서 {report}번 · {SURFACES[args.surface]} · 발견 {len(scan['hits'])}건 · 키 연결 {len(args.key)}건 · 배포 파일 연결 {len(args.file)}건"
        )
        if not args.ci:
            print("실행 정보 미제출 · 이번 배포 판정에 사용할 수 없습니다.")
        print("파일 및 브라우저 검사 범위는 coverage.json과 별도로 대조합니다.")
        return 0
    except FileExistsError:
        message = "같은 번호 또는 경로가 있습니다. 기존 자료를 덮어쓰지 않습니다."
    except (OSError, UnicodeError):
        message = "입력과 저장 폴더의 접근 권한을 확인하세요."
    except ValueError as error:
        message = str(error)
    print(f"변환 중단 — {message}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
