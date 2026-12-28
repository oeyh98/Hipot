"""Bounded, local checks. Only built-in functions can become jobs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from functools import partial
import os
from pathlib import Path
from tempfile import TemporaryDirectory

import hipot_browser as browser
import hipot_build as build
import hipot_egress as egress
import hipot_impact
from hipot_apps import APP_FILES, NAMES, assess_feature
from hipot_apps import WEB as WEB_STATES
from hipot_ci import JUNIT, parse_junit
from hipot_evidence import AREA_LABELS, OUTCOMES
from hipot_followup import compare_rollout, previous_secrets, read_incidents
from hipot_history import PREVIOUS, SCOPE
from hipot_inputs import require
from hipot_keys import assess_web
from hipot_project import FILENAME, declared_usage, read_inventory
from hipot_scope import compare_scope, read_records
from hipot_sessions import count_note
from hipot_source import MANIFESTS
from hipot_web import read_web

LIMIT = 3
LABELS = {
    "source": "로컬 소스",
    "build": "합성 빌드",
    "browser": "브라우저 기록",
    "egress": "외부 전송 기록",
    "web": "웹 키·권한 기록",
    "account": "인증·권한",
    "document": "문서 조회",
    "sharing": "입력·파일·연동",
    "operations": "배포·공급망·운영",
    "alerts": "모의 경보 전달",
    "revocation": "초대와 부여 권한 회수",
    "sessions": "다중 기기 세션 회수와 로그인 복구",
    "admin": "관리자 인증 정책",
    "exports": "개인정보 내보내기 권한과 한도",
    "volume": "대량 조회 경보",
    "downloads": "비정상 다운로드 경보",
    "suspension": "파일 일괄 공유 중지",
    "ai": "AI 열람·발송",
}
FEATURES = {
    "account": ("accounts",),
    "document": ("documents",),
    "sharing": ("input", "files", "integration"),
    "operations": ("pdf",),
    "alerts": (),
    "revocation": (),
    "sessions": (),
    "admin": (),
    "exports": (),
    "volume": (),
    "downloads": (),
    "suspension": (),
    "ai": ("ai",),
    "web": ("web",),
}
WEB = {"coverage.json", "key-policy.json", "incidents.json"}
TRAFFIC = {egress.PROBE, egress.PACKETS}
PROBES = {"build-probe.json", "browser-probe.json"} | TRAFFIC
EXTRA = {"apps", "gitleaks", "external.json", "internal.json", "findings.json", "recheck.json"}
FILES = APP_FILES | PROBES | WEB | EXTRA | {"deployment.json", "rollout.json", PREVIOUS, SCOPE}
IDENTITY = ("project", "app", "environment", "build", "artifact")
STATUS = {
    **OUTCOMES,
    "planned": "실행 예정",
    "error": "실행 오류 또는 입력 형식 확인 필요",
    "blocked": "선행 검사와 연결 불가",
    "partial": "일부 미확인",
    "complete": "검사 완료",
}
DECISIONS = {
    "block": "차단 권고",
    "action": "조치 필요",
    "review": "소스 후보 검토 필요",
    "hold": "확인 필요",
    "clear": "선택 범위 내 지적 없음",
    "preview": "실행 계획",
}
GAPS = {
    "reports": "검사 기록 폴더 확인 불가",
    "extra": "별도 review가 필요한 자료 포함",
    "scope": "기능 목록 또는 배포 대상 확인 필요",
    "multi": "배포 대상이 여러 개입니다. 최상위 기능 자료는 review로, 앱별 폴더는 review apps로 확인하세요.",
    "targets": "여러 대상의 기록이 섞임 · 앱별 review 필요",
    "changed": "검사 중 제출 자료 변경 · 새 실행 필요",
    "empty": "지원하는 설정 파일 또는 검사 기록 없음",
}


def execute(jobs):
    """Submit all independent work first. Never return a worker's exception text."""
    with ThreadPoolExecutor(max_workers=LIMIT, thread_name_prefix="hipot") as pool:
        futures = {key: pool.submit(job) for key, job in jobs.items()}
        results = {}
        for name, future in futures.items():
            try:
                results[name] = future.result()
            except Exception:
                # The worker boundary is intentional. Errors may contain private input.
                results[name] = None
    return results


def stamp(fd):
    entries = {}
    for name in FILES:
        try:
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        entries[name] = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    return entries


def plan(names, inventory, source):
    selected = {"source"} if source else set()
    if names & PROBES:
        selected.update(("build", "browser"))
    if names & TRAFFIC:
        selected.add("egress")
    if names & WEB or ("deployment.json" in names and not names & PROBES):
        selected.add("web")
    if JUNIT in names:
        selected.add("account")
    if "rollout.json" in names:
        selected.add("operations")
    for key in NAMES:
        if {key + "-policy.json", key + "-checks.json"} & names:
            selected.add(key)
    for name, keys in FEATURES.items():
        if inventory and any(inventory["features"].get(key) == "used" for key in keys):
            selected.add(name)
    return [name for name in LABELS if name in selected]


def result(status, decision=None, **details):
    return dict(status=status, decision=decision, **details)


def source_check(scan):
    data, _ = scan()
    return result(
        "partial" if data["gaps"] else "complete",
        "review" if data["candidates"] else None,
        data=data,
    )


def build_chain(root, traffic):
    # Chain in a single worker. No worker waits on a future from its own pool.
    bundle, fingerprint = build.bound_check(root)
    first = result(
        "partial" if bundle["gaps"] else "complete",
        "block" if bundle["decision"] == "block" else None,
        data=bundle,
    )
    chain = dict(build=first, browser=result("blocked"))
    if traffic:
        chain["egress"] = result("blocked")
    if not fingerprint or "changed" in bundle["gaps"]:
        return chain
    try:
        record, digest = browser.check_bound(root, bundle, fingerprint, with_digest=True)
        leaks = sorted({slot for surface in record["surfaces"].values() for slot in surface["server"]})
        chain["browser"] = result(
            "partial" if record["gaps"] else "complete",
            "block" if leaks else None,
            checked=record["checked"],
            surfaces=record["surfaces"],
            gaps=record["gaps"],
        )
    except Exception:
        chain["browser"] = result("error")
        return chain
    # A v2 browser measurement is paired. Losing the companion file is a gap.
    if traffic or digest:
        try:
            data = egress.check_bound(root, record, digest)
            chain["egress"] = result(
                "partial" if data["gaps"] else "complete",
                "block" if data["server"] else None,
                **data,
            )
        except Exception:
            chain["egress"] = result("error")
    return chain


def identity(policy):
    return tuple(policy.get(key) for key in IDENTITY)


def submitted(fd, names, deployment, inventory, name):
    def read(filename):
        return build.metadata(fd, filename) if filename in names else None

    if name == "web":
        coverage = read("coverage.json")
        scope = compare_scope(deployment, coverage)
        inputs = read_web(deployment, coverage, read("key-policy.json"))
        prior = previous_secrets(deployment, read_incidents(read("incidents.json")))
        keys = assess_web(scope, inputs, prior)
        details = {}
        deferred = "gitleaks" in names
        if deferred:
            details["deferred_scans"] = True

        def web_decision(value):
            # A converted report could change an otherwise clear target.
            return "hold" if deferred and value == "clear" else value

        if len(scope.targets) > 1:
            details["targets"] = [
                dict(
                    number=check.number,
                    scope=check.describe(),
                    decision=web_decision(keys.targets[check.number - 1]) if keys else "missing",
                )
                for check in scope.targets
            ]
        if not keys:
            return result("missing", **details), None
        decision = "block" if keys.decision == "block" else None
        status = (
            "partial"
            if deferred or keys.decision == "hold" or keys.gaps or scope.state != "complete"
            else "complete"
        )
        if inventory and inventory["features"].get("web") != "used" and status == "complete":
            status = "conflict" if inventory["features"].get("web") == "unused" else "unverified"
        return result(
            status,
            decision,
            findings=len(keys.findings),
            key_decision=web_decision(keys.decision),
            impacts=hipot_impact.analyze(scope, inputs, keys),
            **details,
        ), None

    policy = read(name + "-policy.json")
    checks = read(name + "-checks.json")
    junit = rollout = None
    if name == "account" and JUNIT in names:
        require(checks is None, "duplicate")
        checks, junit = parse_junit(build.metadata_bytes(fd, JUNIT))
    if name == "operations":
        rollout = read("rollout.json")
        compare_rollout(deployment, compare_scope(deployment, None), rollout)
    review = assess_feature(name, policy, checks, deployment, rollout, junit)
    if not review:
        return result("missing"), None
    status = review.status
    decision = "action" if status in ("fix", "restore") else None
    data = {}
    if review.evidence is not None:
        row = review.records[review.evidence - 1]
        data["areas"] = {
            k: "conflict" if k in row.get("conflicts", {}) else v for k, v in row["areas"].items()
        }
        if "access_coverage" in row:
            data["access_coverage"] = row["access_coverage"]
        if "recovery" in row:
            data["recovery"] = row["recovery"]
        if "exposure" in row:
            data["exposure"] = row["exposure"]
        if "purposes" in row:
            data["purposes"] = row["purposes"]
        if "grant_alert" in row:
            data["grant_alert"] = row["grant_alert"]
            data["incomplete"] = row["grant_alert"]["incomplete"]
        if name == "revocation":
            data["grant_counts"] = row["grant_counts"]
        if name == "sessions":
            data["session_counts"] = row["session_counts"]
        if name in ("admin", "exports", "volume", "downloads", "suspension"):
            data["notes"] = row["notes"]
        if name == "suspension":
            data["counts"] = row["counts"]
            data["incomplete"] = row["incomplete"]
        if name == "downloads":
            data["windows"] = row["windows"]
            data["timing"] = row["timing"]
        if name == "volume":
            data["window"] = row["window"]
            data["timing"] = row["timing"]
            if "controls" in row:
                data["controls"] = row["controls"]
        if name == "admin":
            data["blocked"] = row["blocked"]
    if inventory and not decision:
        if name in ("downloads", "suspension") and policy:
            state = inventory["features"].get("files", "unknown")
            if state == "unused":
                status = "conflict"
            elif state == "unknown" and status == "verified":
                status = "unverified"
        for key in FEATURES[name]:
            state = inventory["features"].get(key, "unknown")
            usage = declared_usage(key, {name: policy}, {name: checks}, inventory)
            if (state == "unused" and usage == "used") or (state == "used" and usage == "unused"):
                status = "conflict"
                break
            if state == "unknown" and usage == "used" and status in ("verified", "excluded"):
                status = "unverified"
    return result(status, decision, **data), identity(policy) if policy else None


def collect(root, fd, files, scan, preview, gaps):
    names = files.keys()
    inventory = deployment = None
    targets = set()
    if names & EXTRA:
        gaps.add("extra")
    if FILENAME in names:
        try:
            inventory = read_inventory(build.metadata(fd, FILENAME))
            targets.add(identity(inventory))
        except (OSError, ValueError):
            gaps.add("scope")
    selected = plan(names, inventory, any(os.path.lexists(root / n) for n in MANIFESTS))
    if not selected:
        gaps.add("empty")
    if preview:
        return {name: result("planned") for name in selected}
    if "deployment.json" in names:
        try:
            deployment = build.metadata(fd, "deployment.json")
            project, rows = read_records(deployment, inventory=True)
            require(rows, "target")
            if len(rows) > 1:
                # Web coverage binds every target separately. Nested feature reports
                # still belong to review --apps and are never read by this worker.
                gaps.add("multi")
            else:
                targets.add(identity(dict(rows[0], project=project)))
        except (OSError, ValueError):
            gaps.add("scope")
            deployment = None
    jobs = {}
    for name in selected:
        if name == "source":
            jobs[name] = partial(source_check, scan)
        elif name == "build":
            jobs[name] = partial(build_chain, root, "egress" in selected)
        elif name not in ("browser", "egress"):
            jobs[name] = partial(submitted, fd, names, deployment, inventory, name)
    results = {}
    for name, value in execute(jobs).items():
        if value is None:
            results[name] = result("error")
            if name == "build":
                results["browser"] = result("blocked")
                if "egress" in selected:
                    results["egress"] = result("blocked")
        elif name == "build":
            results.update(value)
        elif name == "source":
            results[name] = value
        else:
            results[name], target = value
            if target:
                targets.add(target)
    if len(targets) > 1:
        gaps.add("targets")
    return results


def run(scan, *, preview=False, root=Path(".")):
    gaps = set()
    with ExitStack() as stack:
        fd, files = None, {}
        try:
            fd = stack.enter_context(build.folder(root / "security-reports"))
            original = os.fstat(fd)
            files = stamp(fd)
        except FileNotFoundError:
            pass
        except OSError:
            gaps.add("reports")
        checks = collect(root, fd, files, scan, preview, gaps)
        if fd is None and not gaps and os.path.lexists(root / "security-reports"):
            gaps.add("changed")
        if fd is not None:
            try:
                current = os.stat(root / "security-reports", follow_symlinks=False)
                if not os.path.samestat(original, current) or stamp(fd) != files:
                    gaps.add("changed")
            except OSError:
                gaps.add("changed")
    actions = {row["decision"] for row in checks.values()}
    missing = [
        name
        for name, row in checks.items()
        if row["status"] not in ("verified", "excluded", "complete", "planned", "fix", "restore")
        or row.get("incomplete")
        or any(info["incomplete"] for info in row.get("purposes", {}).values())
        or any(
            value not in ("verified", "excluded", "fix", "restore")
            for value in row.get("areas", {}).values()
        )
    ]
    incomplete = bool(missing or gaps)
    priority = next((key for key in ("block", "action", "review") if key in actions), None)
    decision = priority or ("hold" if incomplete else "preview" if preview else "clear")
    return dict(
        mode="parallel-preview" if preview else "parallel",
        worker_limit=LIMIT,
        decision=decision,
        checks=checks,
        incomplete=missing,
        gaps=sorted(gaps),
        not_selected=[key for key in LABELS if key not in checks],
        history_available=bool(files.keys() & {PREVIOUS, SCOPE}),
        exit_code=2 if incomplete else 1 if priority else 0,
    )


def demo():
    """Only fixtures from the installed plugin, all for the same synthetic release."""
    examples = Path(__file__).resolve().parents[1] / "examples"
    with TemporaryDirectory(prefix="hipot-parallel-") as temp:
        root = Path(temp)
        reports = root / "security-reports"
        reports.mkdir()
        for name in ("account", "document", "sharing", "ai"):
            folder = examples / ("project" if name == "account" else name)
            with build.folder(folder) as directory:
                for kind in ("policy", "checks"):
                    filename = f"{name}-{kind}.json"
                    (reports / filename).write_bytes(build.metadata_bytes(directory, filename))
        return dict(run(None, root=root), mode="parallel-demo", synthetic=True)


def summary(report, source_summary):
    if report["mode"] == "parallel-demo":
        yield "[가상 예시] 같은 테스트 빌드의 기능별 기록 4종"
    yield "[hipot · 병렬 검사] " + DECISIONS[report["decision"]]
    chain = " · 빌드 확인 후 브라우저 기록 대조" if "browser" in report["checks"] else ""
    if "egress" in report["checks"]:
        chain = " · 빌드 → 브라우저 → 외부 전송 순으로 대조"
    yield f"선택 {len(report['checks'])}개 · 최대 {LIMIT}개 동시 실행" + chain
    for name, row in report["checks"].items():
        message = LABELS[name] + " · " + STATUS[row["status"]]
        if row["decision"] and row["decision"] != "action":
            message += " · " + DECISIONS[row["decision"]]
        if name == "build" and "data" in row:
            data = row["data"]
            message += f" · 파일 {data['checked']}/{len(data['files'])}개"
        if name == "browser" and "checked" in row:
            message += f" · 위치 {row['checked']}/{len(browser.SURFACES)}곳"
        if "access_coverage" in row:
            info = row["access_coverage"]
            message += f" · 권한·세션 판정 가능 {info['checked']}/{info['required']}건"
        yield message
        if name == "web" and row.get("deferred_scans"):
            yield "  변환된 Gitleaks 자료는 review에서 확인하세요. 대조 전까지 충족 판정을 보류합니다."
        if name == "web" and "targets" in row:
            for target in row["targets"]:
                yield f"  {WEB_STATES[target['decision']]} · {target['scope']}"
        if name == "web" and row.get("impacts"):
            for line in hipot_impact.lines(row["impacts"]):
                yield "  " + line
            yield "  기존 사고 조치와 배포 기록은 review에서 별도로 대조하세요."
        if name == "egress" and "phases" in row:
            for line in egress.details(row):
                yield "  " + line
        if name == "source" and "data" in row:
            lines = iter(source_summary(row["data"]))
            next(lines)  # The parent already printed the section heading.
            for line in lines:
                yield "  " + line
        if row.get("areas"):
            yield "  " + " · ".join(f"{AREA_LABELS[k]} {STATUS[v]}" for k, v in row["areas"].items())
        if name in ("admin", "exports", "volume"):
            for notes in row.get("notes", {}).values():
                yield "  " + " · ".join(notes)
        if name in ("downloads", "suspension"):
            for part, notes in row.get("notes", {}).items():
                yield "  " + " · ".join([AREA_LABELS[part], *notes])
        if "exposure" in row:
            for notes in row["exposure"]["notes"].values():
                yield "  " + " · ".join(notes)
        if "grant_alert" in row:
            yield "  " + " · ".join(row["grant_alert"]["notes"])
        for part, info in row.get("purposes", {}).items():
            yield "  " + " · ".join([AREA_LABELS[part], *info["notes"]])
        if row.get("grant_counts"):
            counts = row["grant_counts"]
            yield f"  회수 확인 {counts['revoked']}건 · 잔존 확인 {counts['remaining']}건 · 미확인 {counts['unknown']}건"
        for part, counts in row.get("session_counts", {}).items():
            if counts:
                yield f"  {AREA_LABELS[part]} · {count_note(counts)}"
        for part, measure in row.get("recovery", {}).items():
            yield "  " + " · ".join([AREA_LABELS[part], *measure["notes"]])
        if name == "build" and "data" in row:
            for item in row["data"]["files"]:
                if item["server"]:
                    yield f"  파일 {item['file']}번 · 서버용 표식 " + ", ".join(
                        map(str, item["server"])
                    )
            for gap in row["data"]["gaps"]:
                yield "  " + build.GAPS[gap]
        if name == "browser":
            for surface, item in row.get("surfaces", {}).items():
                for phase, slots in item["phases"].items():
                    if slots:
                        title = "정상" if phase == "success" else "503 오류"
                        yield f"  {browser.SURFACES[surface]} · {title} · 서버용 표식 " + ", ".join(
                            map(str, slots)
                        )
            for gap in row.get("gaps", []):
                yield "  " + browser.GAPS[gap]
    if report["incomplete"]:
        yield "미완료 · " + ", ".join(LABELS[name] for name in report["incomplete"])
    if report["not_selected"]:
        yield "미선택 · " + ", ".join(LABELS[name] for name in report["not_selected"])
    for gap in report["gaps"]:
        yield "확인 필요 · " + GAPS[gap]
    if report.get("history_available"):
        yield "이력 관련 입력 있음 · 병렬 검사에서는 비교하지 않습니다. 이전 원장과 이번 기록은 review에서 대조하세요."
    if report["mode"] == "parallel-preview":
        yield "검사를 실행하지 않았습니다."
    yield "선택한 자료만 집계합니다. 실제 권한·운영 배포·전체 보안 상태는 별도 확인이 필요합니다."
