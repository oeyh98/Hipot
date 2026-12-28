"""Compare synthetic browser POSTs with a test sink, plus optional offline packet counts."""

from hashlib import sha256
from pathlib import Path
import re

import guard_browser as browser
import guard_build as build
from guard_inputs import parse_json, require

PROBE = "egress-probe.json"
PACKETS = "egress-tshark.json"
DESTINATIONS = browser.EVENTS
GAPS = {
    "binding": "같은 실행의 브라우저·전송 기록 연결 불가",
    "record": "외부 전송 기록 누락 또는 형식 오류",
    "control": "대조 요청 또는 대조 수신에서 공개용 0번 확인 불가",
    "request": "예정된 요청 미관찰",
    "phase": "같은 경로의 브라우저 동작 확인 필요",
    "receiver": "테스트 수신 미확인",
    "conflict": "요청과 수신 기록 불일치",
    "marker": "다른 실행·미등록 번호 또는 불완전한 표식",
    "packets": "선택한 TShark 집계의 연결 또는 형식 확인 필요",
    "traffic": "목적지별 통신 여부가 테스트 기록과 일치하지 않음",
}
STATUS = {
    "unavailable": "선행 자료 미확인으로 대조 생략",
    "absent": "미제출 · 선택 사항",
    "invalid": "대조 불가",
    "ready": "연결 확인",
    "matched": "목적지별 통신 여부 일치",
    "mismatch": "목적지별 통신 여부 불일치",
    "incomplete": "요청 기록 부족으로 대조 미완료",
}


def tshark_summary(egress_bytes, exports):
    """Trusted lab adapter only. One prefiltered frame.number column per test sink, no PCAP."""
    require(isinstance(exports, dict) and exports.keys() == set(DESTINATIONS.values()), "packets")
    counts = {}
    for key, column in exports.items():
        require(isinstance(column, bytes) and len(column) <= 65536, "packets")
        frames = column.splitlines()
        require(
            len(frames) <= 4096 and all(re.fullmatch(rb"[1-9][0-9]{0,9}", f) for f in frames), "packets"
        )
        require(len(set(frames)) == len(frames), "packets")
        counts[key] = len(frames)
    return dict(version=1, egress_sha256=sha256(egress_bytes).hexdigest(), counts=counts)


def packet_check(fd, raw, transport, phases, gaps, preview):
    try:
        try:
            info = build.metadata(fd, PACKETS)
        except FileNotFoundError:
            return dict(status="absent")
        require(
            isinstance(info, dict) and info.keys() == {"version", "egress_sha256", "counts"}, "packets"
        )
        require(type(info["version"]) is int and info["version"] == 1, "packets")
        require(info["egress_sha256"] == sha256(raw).hexdigest(), "packets")
        counts = info["counts"]
        require(isinstance(counts, dict) and counts.keys() == set(DESTINATIONS.values()), "packets")
        require(all(type(v) is int and 0 <= v <= 4096 for v in counts.values()), "packets")
    except (OSError, ValueError):
        gaps.add("packets")
        return dict(status="invalid")
    if preview:
        return dict(status="ready")
    # Frame counts do not establish delivery, payload or even the number of requests.
    status = "matched"
    for phase, destination in DESTINATIONS.items():
        row = phases.get(phase)
        if not row or row["request"] is None:
            if status != "mismatch":
                status = "incomplete"
            continue
        expected = transport == "isolated" and not row["blocked"]
        if bool(counts[destination]) != expected:
            status = "mismatch"
            gaps.add("traffic")
    return dict(status=status, counts=counts)


def validate_row(row, phase):
    require(
        isinstance(row, dict) and row.keys() == {"destination", "request", "blocked", "receiver"},
        "record",
    )
    require(row["destination"] == DESTINATIONS[phase] and type(row["blocked"]) is bool, "record")


def evaluate_phase(data, phase, slots):
    row = data["observed"][phase]
    validate_row(row, phase)
    gaps = set()
    control = data["controls"].get(phase)
    public = dict(slots=[0], unknown=False)
    try:
        validate_row(control, phase)
        for key in ("request", "receiver"):
            browser.validate_reading(control[key], slots)
        if control["blocked"] or control["request"] != public or control["receiver"] != public:
            gaps.add("control")
    except ValueError:
        gaps.add("control")

    def reading(key):
        item = row[key]
        if item is not None:
            try:
                browser.validate_reading(item, slots)
            except ValueError:
                gaps.add("record")
                return None
        return item

    request, receiver = reading("request"), reading("receiver")
    if request is None:
        gaps.add("request")
    if row["blocked"]:
        if receiver is not None or request is None:
            gaps.add("conflict")
    elif receiver is None:
        gaps.add("receiver")
    elif request != receiver:
        gaps.add("conflict")
    if any(reading and reading["unknown"] for reading in (request, receiver)):
        gaps.add("marker")
    return dict(
        destination=DESTINATIONS[phase],
        request=request["slots"] if request else None,
        blocked=row["blocked"],
        receiver=receiver["slots"] if receiver else None,
        gaps=sorted(gaps),
    )


def check_bound(root, record, digest, *, preview=False):
    gaps = set()
    phases = {}
    packets = dict(status="unavailable")
    transport = None
    try:
        require(digest is not None, "binding")
        with build.folder(root / "security-reports") as fd:
            raw = build.metadata_bytes(fd, PROBE)
            data = parse_json(raw, "record")
            keys = {"version", "browser_sha256", "transport", "observed", "controls"}
            require(isinstance(data, dict) and data.keys() == keys, "record")
            require(type(data["version"]) is int and data["version"] == 1, "record")
            require(data["browser_sha256"] == digest, "binding")
            require(data["transport"] in ("memory", "isolated"), "record")
            for group in ("controls", "observed"):
                require(
                    isinstance(data[group], dict) and data[group].keys() <= DESTINATIONS.keys(), "record"
                )
            transport = data["transport"]
            if not preview:
                for phase in DESTINATIONS:
                    try:
                        require(phase in data["observed"], "record")
                        phases[phase] = evaluate_phase(data, phase, record["build"]["slots"])
                        event = record["surfaces"][DESTINATIONS[phase]]
                        if not event["complete"]:
                            phases[phase]["gaps"].append("phase")
                        gaps.update(phases[phase]["gaps"])
                    except ValueError:
                        gaps.add("record")
            packets = packet_check(fd, raw, transport, phases, gaps, preview)
    except (OSError, ValueError) as exc:
        gaps.add("binding" if str(exc) == "binding" else "record")
    server = sorted(
        {n for row in phases.values() for key in ("request", "receiver") for n in row[key] or [] if n}
    )
    return dict(
        transport=transport,
        phases=phases,
        tshark=packets,
        checked=sum(not row["gaps"] for row in phases.values()),
        server=server if phases else None,
        gaps=sorted(gaps),
    )


def check(root=Path("."), *, preview=False, demo=False, runtime_error=False):
    bundle, fingerprint = build.bound_check(root, preview=preview)
    record, digest = browser.check_bound(
        root,
        bundle,
        fingerprint,
        preview=preview,
        demo=demo,
        runtime_error=runtime_error,
        with_digest=True,
    )
    traffic = check_bound(root, record, digest, preview=preview)
    block = bool(traffic["server"]) or record["decision"] == "block"
    incomplete = record["exit_code"] == 2 or traffic["gaps"]
    return dict(
        mode="egress-demo" if demo else "egress-preview" if preview else "egress",
        synthetic=True,
        browser=record,
        egress=traffic,
        decision="block" if block else "hold" if incomplete else "preview" if preview else "clear",
        exit_code=2 if incomplete else 1 if block else 0,
    )


def markers(values):
    if values is None:
        return "미확인"
    labels = ["공개용 0번" if v == 0 else f"서버용 {v}번" for v in values]
    return ", ".join(labels) or "표식 없음"


def details(data):
    sink = "메모리 모의 수신기" if data["transport"] == "memory" else "격리 테스트 수신기"
    if data["transport"]:
        yield f"{sink} · 정상·오류 경로 {data['checked']}/2 확인"
    for phase, row in data["phases"].items():
        title = "정상 · 분석" if phase == "success" else "503 오류 · 오류 보고"
        receipt = "전송 전 차단" if row["blocked"] else "수신 " + markers(row["receiver"])
        if row["blocked"] and row["receiver"] is not None:
            receipt += " · 수신 기록 충돌 " + markers(row["receiver"])
        yield title + " · 요청 " + markers(row["request"]) + " · " + receipt
        for gap in row["gaps"]:
            yield "  " + GAPS[gap]
    shown = {gap for row in data["phases"].values() for gap in row["gaps"]}
    for gap in data["gaps"]:
        if gap not in shown:
            yield "확인 필요 · " + GAPS[gap]
    packets = data["tshark"]
    line = "TShark · " + STATUS[packets["status"]]
    if "counts" in packets:
        counts = packets["counts"]
        line += f" · 분석 {counts['analytics']}개 · 오류 보고 {counts['errors']}개 프레임"
    yield line
    yield "합성 테스트 결과입니다. 실제 외부 전송이나 운영 유출을 확인하지 않습니다."


def summary(report):
    title = (
        "서버용 표식 발견 · 배포 차단 권고"
        if report["decision"] == "block"
        else build.DECISIONS[report["decision"]]
    )
    yield "[Guard · 외부 전송 검사] " + title
    if report["mode"] == "egress-preview":
        yield "빌드·브라우저·전송 기록의 연결만 확인합니다."
        for gap in report["egress"]["gaps"]:
            yield GAPS[gap]
    else:
        yield from details(report["egress"])
    yield from browser.summary(report["browser"])
