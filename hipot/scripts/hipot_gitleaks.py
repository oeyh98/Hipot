"""Bind previously normalized Gitleaks reports to release records without asserting coverage."""

import re

from hipot_inputs import choice, identifier, load, positive_number, require
from hipot_scope import ENVIRONMENTS, binding_gaps

SURFACES = {"source": "프론트 소스", "build": "빌드 파일"}
BINDING = ("project", "app", "environment", "build", "artifact")
CI = ("source", "run", "rule_version")


def validate_scan(scan):
    required = {*BINDING, "surface", "hits"}
    require(
        isinstance(scan, dict) and scan.keys() in (required, required.union(CI)),
        "대상 정보와 hits가 필요합니다. 원본은 import_gitleaks.py로 먼저 변환하세요.",
    )
    for key in ("project", "app", "artifact", "source", "run"):
        if key in scan:
            identifier(scan, key, "Gitleaks")
    for key in ("build", "rule_version"):
        if key in scan:
            positive_number(scan[key], f"Gitleaks {key}")
    choice(scan["environment"], ENVIRONMENTS, "Gitleaks 환경")
    surface = choice(scan["surface"], SURFACES, "Gitleaks 위치")
    require(isinstance(scan["hits"], list), "Gitleaks hits 배열이 필요합니다.")
    fields = {"ref", "file"} if surface == "build" else {"ref"}
    for n, hit in enumerate(scan["hits"], 1):
        label = f"Gitleaks 발견 {n}번"
        require(isinstance(hit, dict) and hit.keys() <= fields, f"{label}의 필드를 확인하세요.")
        for key in hit:
            identifier(hit, key, label)


def read_scans(directory):
    root = directory / "gitleaks"
    require(not root.is_symlink(), "gitleaks 폴더에 심볼릭 링크를 사용할 수 없습니다.")
    if not root.exists():
        return []
    require(root.is_dir(), "gitleaks 폴더를 확인하세요.")
    reports = []
    for path in root.iterdir():
        if path.name == ".DS_Store":
            continue
        require(
            re.fullmatch(r"[1-9][0-9]{0,8}\.json", path.name),
            "gitleaks 폴더에는 번호가 붙은 변환 결과만 넣으세요.",
        )
        number = int(path.stem)
        try:
            scan = load(path)
            validate_scan(scan)
        except ValueError as error:
            raise ValueError(f"Gitleaks 보고서 {number}번 · {error}") from None
        reports.append((number, scan))
    return sorted(reports, key=lambda item: item[0])


def attach_scans(scans, project, by_app):
    summaries = []
    for number, scan in scans:
        title = f"Gitleaks 보고서 {number}번"
        binding = by_app.get((scan["app"], scan["environment"]))
        target = None
        if binding is None or project != scan["project"]:
            gaps = ["프로젝트·앱·환경 연결 미확인"]
        else:
            target, expected, kinds = binding
            gaps = binding_gaps(expected, scan, True)
            if gaps:
                target.gaps.append(f"{title}의 대상 또는 출처 대조 필요")
        hits = scan["hits"]
        surface = scan["surface"]
        summaries.append(
            {
                "report": number,
                "target": target.number if target else None,
                "surface": surface,
                "count": len(hits),
                "gaps": gaps,
            }
        )
        if gaps:
            continue
        for row, hit in enumerate(hits, 1):
            # A redaction marker is not an identity. Unmapped rows cannot share a policy.
            ref = hit.get("ref", (number, row))
            label = f"{title} · 발견 {row}번"
            if surface == "source":
                target.record([ref], f"{label} · 프론트 소스", delivered=False)
            elif hit.get("file") in kinds:
                kind = kinds[hit["file"]]
                target.record([ref], f"{label} · 배포 파일({kind})", delivered=True)
            else:
                target.record([ref], f"{label} · 배포 파일 연결 미확인", delivered=False, unlisted=True)
    return summaries


def scan_summary(item):
    target = f"대상 {item['target']}번" if item["target"] else "대상 미확인"
    state = "판정 제외 · " + ", ".join(item["gaps"]) if item["gaps"] else "실행 정보 일치"
    return f"Gitleaks 보고서 {item['report']}번 · {target} · {SURFACES[item['surface']]} · 발견 {item['count']}건 · {state}"
