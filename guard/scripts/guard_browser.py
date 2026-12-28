"""Bound, redacted browser evidence from the offline Playwright test adapter."""

from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import guard_build as build
from guard_inputs import parse_json, require

BROWSER = Path(__file__).resolve().parents[1] / "browser"
PHASES = ("success", "failure")
SURFACES = {
    "ssr": "서버 렌더링",
    "initial": "초기 데이터",
    "api": "API 응답",
    "storage": "브라우저 저장소",
    "cache": "캐시",
    "errors": "오류 보고",
    "analytics": "분석 이벤트",
}
EVENTS = {"success": "analytics", "failure": "errors"}
FIELDS = (SURFACES.keys() - {"storage"}) | {"local", "session"}
GAPS = {
    "record": "브라우저 기록 누락 또는 형식 오류",
    "binding": "브라우저 기록과 빌드가 일치하지 않음",
    "phase": "정상 또는 503 오류 경로 실행 미완료",
    "control": "위치별 대조값 또는 관찰 근거 부족",
    "marker": "다른 실행·미등록 번호 또는 불완전한 표식",
    "runtime": "내장 예시의 Node.js·Playwright·Chromium 설치 상태와 실행 권한 확인 필요",
}


def validate_reading(item, slots):
    require(isinstance(item, dict) and item.keys() == {"slots", "unknown"}, "record")
    values = item["slots"]
    require(type(item["unknown"]) is bool and isinstance(values, list), "record")
    require(all(type(v) is int and 0 <= v <= slots for v in values), "record")
    require(values == sorted(set(values)), "record")


def validate(data, slots):
    require(isinstance(data, dict) and type(data.get("version")) is int, "record")
    require(data["version"] in (1, 2), "record")
    fields = {"version", "build_sha256", "observed", "controls"}
    if data["version"] == 2:
        fields.add("measurement")
        name = data.get("measurement")
        require(isinstance(name, str) and re.fullmatch("[0-9a-f]{32}", name), "record")
    require(data.keys() == fields, "record")
    for key in ("observed", "controls"):
        group = data[key]
        require(isinstance(group, dict) and group.keys() == set(PHASES), "record")
        for readings in group.values():
            if readings is None:
                continue
            require(isinstance(readings, dict) and readings.keys() <= FIELDS, "record")
            for item in readings.values():
                validate_reading(item, slots)


def evaluate(data, gaps):
    if any(data[group][phase] is None for group in ("controls", "observed") for phase in PHASES):
        gaps.add("phase")
    results = {}
    for surface in SURFACES:
        fields = ("local", "session") if surface == "storage" else (surface,)
        complete = True
        phases = {}
        for phase in PHASES:
            seen = set()
            observed = data["observed"][phase] or {}
            controls = data["controls"][phase] or {}
            required = surface not in EVENTS.values() or surface == EVENTS[phase]
            if not required and surface not in observed:
                continue
            for field in fields:
                reading = observed.get(field)
                control = controls.get(field)
                if reading:
                    seen.update(reading["slots"])
                if not reading or not control or control["slots"] != [0]:
                    gaps.add("control")
                    complete = False
                if (reading and reading["unknown"]) or (control and control["unknown"]):
                    gaps.add("marker")
                    complete = False
            phases[phase] = sorted(seen - {0}) if any(key in observed for key in fields) else None
        results[surface] = dict(
            complete=complete,
            phases=phases,
            server=sorted({n for values in phases.values() for n in values or []}),
        )
    return results


def check(root=Path("."), *, preview=False, demo=False, runtime_error=False):
    bundle, fingerprint = build.bound_check(root, preview=preview)
    return check_bound(
        root, bundle, fingerprint, preview=preview, demo=demo, runtime_error=runtime_error
    )


def check_bound(
    root, bundle, fingerprint, *, preview=False, demo=False, runtime_error=False, with_digest=False
):
    """Reuse the exact build observation, including its private receipt fingerprint."""
    gaps = set()
    surfaces = {}
    digest = None
    try:
        if runtime_error:
            gaps.add("runtime")
        elif not fingerprint or "changed" in bundle["gaps"]:
            gaps.add("binding")
        else:
            with build.folder(root / "security-reports") as reports:
                raw = build.metadata_bytes(reports, "browser-probe.json")
                data = parse_json(raw, "record")
            validate(data, bundle["slots"])
            if data["build_sha256"] != fingerprint:
                gaps.add("binding")
            else:
                if data["version"] == 2:
                    digest = sha256(raw).hexdigest()
                if not preview:
                    surfaces = evaluate(data, gaps)
    except (OSError, ValueError):
        gaps.add("record")
    leaks = sorted({n for result in surfaces.values() for n in result["server"]})
    block = bool(leaks) or bundle["decision"] == "block"
    incomplete = bool(gaps or bundle["gaps"])
    result = dict(
        mode="browser-demo" if demo else "browser-preview" if preview else "browser",
        synthetic=True,
        build=bundle,
        surfaces=surfaces,
        gaps=sorted(gaps),
        checked=sum(row["complete"] for row in surfaces.values()),
        decision="block" if block else "hold" if incomplete else "preview" if preview else "clear",
        exit_code=2 if incomplete else 1 if block else 0,
    )
    return (result, digest) if with_digest else result


def launch_demo(receipt):
    # No working-directory module lookup, inherited NODE_OPTIONS or user-supplied scripts.
    binary = next(
        (
            Path(d) / "node"
            for d in (
                "/opt/homebrew/bin",
                "/usr/local/bin",
                "/usr/bin",
                "/home/linuxbrew/.linuxbrew/bin",
            )
            if (Path(d) / "node").is_file()
        ),
        None,
    )
    if not binary:
        raise ValueError("runtime")
    env = {k: os.environ[k] for k in ("HOME", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH") if k in os.environ}
    result = subprocess.run(
        [str(binary), "demo.cjs"], input=receipt, capture_output=True, cwd=BROWSER, env=env, timeout=55
    )
    require(result.returncode == 0 and not result.stderr, "runtime")
    return result.stdout


def demo(evaluate_records=check):
    with TemporaryDirectory(prefix="guard-browser-") as temp:
        root = Path(temp)
        reports = root / "security-reports"
        reports.mkdir()
        dist = root / "dist"
        dist.mkdir()
        probe = build.new_probe(1)
        js = (
            (BROWSER / "counter.js").read_bytes().replace(b"__GUARD_COUNTER__", probe.values[0].encode())
        )
        (dist / "counter.js").write_bytes(js)
        target = dict(
            app="customer", environment="development", source="counter-test", build=1, artifact="example"
        )
        release = dict(target, run=probe.run, rule_version=1, files=[dict(id="entry", kind="js")])
        (reports / "deployment.json").write_text(
            json.dumps(dict(project="counter", targets=[release])), encoding="utf-8"
        )
        receipt = probe.receipt(
            dict(target, project="counter"), probe.values, {"entry": ("counter.js", js)}, control="entry"
        )
        raw = json.dumps(receipt).encode()
        (reports / "build-probe.json").write_bytes(raw)
        try:
            result = parse_json(launch_demo(raw), "runtime")
            require(isinstance(result, dict) and result.keys() == {"browser", "egress"}, "runtime")
            require(isinstance(result["browser"], str), "runtime")
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return evaluate_records(root, demo=True, runtime_error=True)
        (reports / "browser-probe.json").write_bytes(result["browser"].encode())
        (reports / "egress-probe.json").write_bytes(json.dumps(result["egress"]).encode())
        return evaluate_records(root, demo=True)


def summary(report):
    if report["mode"] == "browser-demo":
        yield "[가상 예시] 격리된 Chromium · 합계 화면의 정상 응답과 503 오류"
    yield "[Guard · 합성 브라우저 검사] " + build.DECISIONS[report["decision"]]
    if report["mode"] == "browser-preview":
        yield "빌드 목록과 브라우저 기록의 연결만 대조합니다."
    else:
        bundle = report["build"]
        yield (
            f"빌드 파일 {bundle['checked']}/{len(bundle['files'])}개 확인 · "
            f"브라우저 {report['checked']}/{len(SURFACES)}곳 확인"
        )
        for item in bundle["files"]:
            if item["server"]:
                yield f"빌드 파일 {item['file']}번 · 서버용 표식 " + ", ".join(map(str, item["server"]))
        for name, row in report["surfaces"].items():
            parts = []
            for phase, found in row["phases"].items():
                if found:
                    label = "정상" if phase == "success" else "503 오류"
                    parts.append(label + " · 서버용 표식 " + ", ".join(f"{n}번" for n in found))
            if not row["complete"]:
                parts.append("확인 미완료")
            yield SURFACES[name] + " · " + (" · ".join(parts) or "서버용 미발견")
    for gap in report["build"]["gaps"]:
        yield "빌드 확인 필요 · " + build.GAPS[gap]
    for gap in report["gaps"]:
        yield "확인 필요 · " + GAPS[gap]
    yield "테스트 표식의 전달만 판단합니다. 실제 서비스와 외부 수집기에는 접속하지 않습니다."
