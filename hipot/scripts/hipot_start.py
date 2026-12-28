"""First-run guidance. Filenames indicate possible inputs, never validated outcomes."""

import os
import stat

import hipot_artifacts
from hipot_apps import APP_FILES
from hipot_build import folder
from hipot_ci import JUNIT
from hipot_egress import PROBE as EGRESS
from hipot_history import PREVIOUS, SCOPE
from hipot_parallel import FILES, PROBES, TRAFFIC
from hipot_source import regular

ISSUES = {"external.json", "internal.json", "findings.json"}
ACCOUNT = {JUNIT, "account-checks.json"}
ACTIONS = {
    "public_name": "해당 변수의 용도를 확인하세요. 서버 전용이면 공개 변수에서 분리한 뒤 scan으로 다시 확인하세요.",
    "candidate": "소유자와 공개 허용 여부를 확인하세요. 비밀값이면 소스에서 제거하고 교체 후 scan으로 다시 확인하세요.",
    "root": "지원하는 설정 파일이 있는 프로젝트 루트에서 scan을 실행하세요.",
    "tool": "로컬 Gitleaks 설치 경로를 확인한 뒤 scan을 다시 실행하세요.",
    "source_gap": "아래 미완료 사유를 확인하고 같은 범위에서 scan을 다시 실행하세요.",
    "unreadable": "검사 기록 폴더와 입력이 링크가 아닌 일반 폴더와 파일인지 확인하세요.",
    "duplicate": "계정 시험 결과는 전용 JUnit과 JSON 중 한 형식만 준비하세요.",
    "policy": "시험 결과와 대조할 계정 승인 기준을 준비하세요.",
    "tests": "계정 승인 기준에 맞는 전용 JUnit 또는 계정 검사 JSON을 준비하세요.",
    "ci": "review ci accounts로 계정 승인 기준과 시험 결과를 대조하세요.",
    "current": "같은 프로젝트의 이번 검사 기록을 준비한 뒤 review로 이전 원장과 비교하세요.",
    "history": "review로 이번 기록과 이전 원장을 비교하세요.",
    "history_scope": "기존 지적만 비교하려면 history-scope.json에 같은 프로젝트의 식별 정보를 준비하세요.",
    "issues": "재검사할 원본 지적 보고서를 함께 준비하세요.",
    "review": "review로 준비한 기록과 승인 기준을 대조하세요.",
    "apps": "review apps로 앱별 자료와 배포 대상을 대조하세요.",
    "apps_deployment": "여러 앱을 검토할 배포 목록을 먼저 준비하세요.",
    "apps_conflict": "최상위 기능 자료와 앱별 기록이 섞였습니다. 기능 자료를 앱별로 구분하세요.",
    "evidence": "이번에 검토할 지적이나 검사 기록을 함께 준비하세요.",
    "egress_inputs": "패킷 집계와 같은 실행의 전송 기록을 준비하세요.",
    "build_inputs": "같은 테스트 빌드의 배포 목록과 표식 기록을 함께 준비하세요.",
    "browser_inputs": "같은 빌드의 브라우저 관찰 기록을 준비하세요.",
    "egress": "scan egress로 브라우저 관찰과 전송 기록을 대조하세요.",
    "browser": "scan browser로 테스트 빌드와 브라우저 관찰 기록을 대조하세요.",
    "build": "scan build로 테스트 빌드의 표식 전달 여부를 확인하세요.",
    "artifacts": "이번 배포 대상과 로컬 출력 범위를 대조한 뒤 격리 빌드에서 표식 검사를 준비하세요.",
    "artifact_gap": "웹 출력 폴더의 링크·읽기 권한과 집계 한도를 확인하세요.",
    "packages": "배포할 웹 앱과 아래 패키지별 출력 범위를 대조하세요. 공통 라이브러리는 따로 구분하세요.",
    "scope": "init 미리보기로 이 프로젝트에서 확인할 앱과 기능을 정하세요.",
    "prepare": "init 준비로 이번 검사에 필요한 자료와 넣을 위치를 확인하세요.",
}


def scope_action(report):
    gaps = report["gaps"]
    limits = report.get("limit_reasons", {})
    if "no_project" in gaps:
        if "link" in gaps:
            return "링크가 아닌 일반 설정 파일이 있는 프로젝트 루트인지 확인하세요."
        return "package.json, manage.py, pyproject.toml 등 설정 파일이 있는 프로젝트 루트에서 범위를 다시 확인하세요."
    if any(key in limits for key in ("files", "total_size", "entries", "depth")):
        if report.get("metadata_only") and not report["subprojects"]["count"]:
            return "담당자와 앱별 설정 파일 위치 및 공용 모듈의 범위를 확인하세요."
        return "설정 파일이 있는 앱 하나에서 범위를 다시 확인하세요. 다른 앱과 공용 모듈은 별도 확인이 필요합니다."
    if "file_size" in limits:
        return "크기 한도를 넘는 파일은 별도로 검토하세요."
    if "link" in gaps:
        return "링크는 따라가지 않습니다. 제외한 대상이 프로젝트 범위에 필요한지 확인하세요."
    if gaps:
        return "아래 사유를 확인한 뒤 프로젝트 범위를 다시 확인하세요."
    return "원하는 범위와 일치하면 이 폴더에서 scan으로 소스 검사를 시작할 수 있습니다."


def route(names):
    if not names:
        return None
    if names in ({"project-scope.json"}, {"project-scope.json", "deployment.json"}):
        return "prepare"
    if "recheck.json" in names and not names & ISSUES:
        return "issues"
    if "apps" in names:
        if names & APP_FILES:
            return "apps_conflict"
        return "apps" if "deployment.json" in names else "apps_deployment"
    if ACCOUNT <= names:
        return "duplicate"
    if names & ACCOUNT and "account-policy.json" not in names:
        return "policy"
    if PREVIOUS in names:
        current = names - {PREVIOUS, SCOPE, "gitleaks", "key-policy.json"} - PROBES
        if not current:
            return "current"
        if SCOPE not in names and current <= ISSUES | {"recheck.json"}:
            return "history_scope"
        return "history"
    if names <= {SCOPE, "gitleaks", "key-policy.json"}:
        return "evidence"
    if names & ISSUES:
        return "review"
    if "account-policy.json" in names:
        return "ci" if names & ACCOUNT else "tests"
    if names & PROBES:
        if not {"deployment.json", "build-probe.json"} <= names:
            return "build_inputs"
        if names & TRAFFIC:
            if EGRESS not in names:
                return "egress_inputs"
            return "egress" if "browser-probe.json" in names else "browser_inputs"
        return "browser" if "browser-probe.json" in names else "build"
    return "review"


def inputs():
    names = set()
    try:
        with folder("security-reports") as fd:
            for name in FILES:
                try:
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if name in ("apps", "gitleaks"):
                    if not stat.S_ISDIR(info.st_mode):
                        return "unreadable"
                elif not regular(info):
                    return "unreadable"
                names.add(name)
    except FileNotFoundError:
        return None
    except OSError:
        return "unreadable"
    return route(names)


def guidance(report, inventory):
    gaps = report["gaps"]
    valid = bool(report["stacks"]) and "no_project" not in gaps
    artifacts = inventory.artifacts.report(
        inventory.traversal_limited or "link" in gaps or "unreadable" in gaps
    )
    packages = inventory.artifacts.packages(inventory.paths)
    records = inputs() if valid else None
    if report["candidates"]:
        hits = report["findings"]
        names_only = (
            hits and "truncated" not in gaps and all(hit["kind"] == "public_name" for hit in hits)
        )
        action = "public_name" if names_only else "candidate"
    elif "no_project" in gaps:
        action = "root"
    elif "tool_missing" in gaps:
        action = "tool"
    elif gaps:
        action = "source_gap"
    elif not records and artifacts["status"] == "partial":
        action = "artifact_gap"
    elif not records and packages["total"] > 1 and artifacts["total"]:
        action = "packages"
    else:
        action = records or ("artifacts" if artifacts["total"] else "scope")
    return dict(artifacts=artifacts, packages=packages, records=records, next_action=action)


def introduction(report, paths=None):
    data = report["first_run"]
    count = report["candidates"]
    if count is None:
        status = "미검사"
    elif report["gaps"]:
        status = f"일부 미완료 · 확인한 범위에서 후보 {count}건"
    else:
        status = f"선택한 범위에서 후보 {count}건"
    yield f"[hipot · 로컬 소스 검사] {status}"
    action = data["next_action"]
    if action == "source_gap" and ("limit" in report["gaps"] or "link" in report["gaps"]):
        yield "다음 행동 · " + scope_action(report)
    else:
        yield "다음 행동 · " + ACTIONS[action]
    yield hipot_artifacts.describe(data["artifacts"])
    yield from hipot_artifacts.describe_packages(data["packages"], paths)
    if data["records"]:
        yield (
            "검사 기록 · 입력 경로 확인 불가"
            if data["records"] == "unreadable"
            else "검사 기록 · 관련 입력 있음 · 내용 미검토"
        )
