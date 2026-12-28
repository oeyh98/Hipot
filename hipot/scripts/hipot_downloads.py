"""Verify delivery of two independent file download alerts from synthetic records."""

from collections import Counter, deque
from itertools import groupby
from operator import itemgetter

from hipot_alerts import STAGES, compare_timing
from hipot_evidence import (
    DOWNLOAD_AREAS,
    OUTCOMES,
    Area,
    feature_review,
    read_policy,
    read_results,
    worst_status,
)
from hipot_inputs import choice, positive_number, require
from hipot_requests import complete_sequence, validate_sequence

POLICY = "downloads-policy.json"
CHECKS = "downloads-checks.json"
REQUEST = {"id", "tenant", "subject", "file", "seconds", "result"}
COMMON = {"id", "tenant", "subject", "request_count", "window_seconds", "recipient", "max_seconds"}
LIMITS = {"download_repeat": "max_downloads", "download_distinct": "max_files"}


def read_drills(source, where, receipts=None):
    drills = source.get("drills", {})
    require(
        isinstance(drills, dict) and drills.keys() <= DOWNLOAD_AREAS.keys(),
        f"{where} drills를 확인하세요.",
    )
    for key, item in drills.items():
        label = f"{where} drills.{key}"
        if receipts is None:
            fields = COMMON | {LIMITS[key]}
            if key == "download_repeat":
                fields.add("file")
            require(
                isinstance(item, dict) and item.keys() == fields, f"{label} 승인 조건을 확인하세요."
            )
            choice(item["tenant"], ("A", "B"), label)
            for field in fields - {"tenant"}:
                positive_number(item[field], f"{label} {field}")
            require(
                item["request_count"] > item[LIMITS[key]],
                f"{label} 기준을 넘길 수 있는 요청 수가 필요합니다.",
            )
        else:
            require(
                isinstance(item, dict) and item.keys() <= STAGES.keys(), f"{label} 단계를 확인하세요."
            )
            validate_sequence(item, label, REQUEST)
            delivery = item.get("delivery", {})
            if "receipt" in delivery:
                receipts[delivery["receipt"]] += 1
    return drills


def first_crossing(requests, case):
    """Count transfers of one file or distinct files in (t - window, t], including ties."""
    repeat = "file" in case
    selected = (
        r
        for r in requests
        if r["result"] == "delivered"
        and r["tenant"] == case["tenant"]
        and r["subject"] == case["subject"]
        and (not repeat or r["file"] == case["file"])
    )
    active = deque()
    files = Counter()
    for second, group in groupby(sorted(selected, key=itemgetter("seconds")), itemgetter("seconds")):
        while active and active[0]["seconds"] <= second - case["window_seconds"]:
            expired = active.popleft()["file"]
            files[expired] -= 1
            if not files[expired]:
                del files[expired]
        for request in group:
            active.append(request)
            files[request["file"]] += 1
        crossed = len(active) > case["max_downloads"] if repeat else len(files) > case["max_files"]
        if crossed:
            return dict(seconds=second, downloads=len(active), files=len(files))
    return None


def threshold(area, case, event, ids):
    if not case:
        area.issue("missing", "다운로드 시험 승인 기준 미제출")
        return None
    if ids[case["id"]] != 1:
        area.issue("conflict", "승인한 모의 사건 번호 중복")
        return None
    limit = (
        f"같은 파일 {case['max_downloads']}회"
        if "file" in case
        else f"서로 다른 파일 {case['max_files']}개"
    )
    area.notes.append(f"최근 {case['window_seconds']}초 동안 {limit} 초과 기준")
    requests = complete_sequence(
        area,
        case,
        event,
        REQUEST,
        label="모의 다운로드",
        missing="요청 번호·대상·파일·시각 또는 전송 결과 미확인",
    )
    if not requests:
        return None
    if any(r["result"] in ("skip", "error") for r in requests):
        area.issue("missing", "요청 미실시 또는 시험 오류로 전송 여부 미확인")
        return None
    window = first_crossing(requests, case)
    if not window:
        area.issue("missing", "같은 고객사·사용자의 다운로드가 기준을 넘은 기록 없음")
        return None
    area.notes.append(
        f"시험 시작 {window['seconds']}초 후 최초 초과 · 전송 {window['downloads']}회 · 파일 {window['files']}개"
    )
    return window


def result_rows(record):
    for key, label in DOWNLOAD_AREAS.items():
        status = "conflict" if key in record.get("conflicts", {}) else record["areas"][key]
        yield key, "06", label, status, record["notes"][key]


def assess_downloads(policy, data, deployment):
    if policy is None and data is None:
        return None
    read_policy(policy, POLICY, {"drills"})
    expected = read_drills(policy or {}, POLICY)
    ids = Counter(item["id"] for item in expected.values())
    project, rows = read_results(data, CHECKS, {}, {"drills"})
    receipts = Counter()
    for n, row in enumerate(rows, 1):
        where = f"{CHECKS} {n}번"
        require("checks" not in row, f"{where}에는 drills를 사용하세요.")
        read_drills(row, where, receipts)

    def evaluate(row, number):
        areas, actions, notes, windows, timing = {}, [], {}, {}, {}
        for key, label in DOWNLOAD_AREAS.items():
            area = Area(label)
            case = expected.get(key)
            drill = row.get("drills", {}).get(key, {})
            window = threshold(area, case, drill.get("event", {}), ids)
            windows[key] = window
            timing[key] = (
                compare_timing(area, case, drill, receipts, start=window["seconds"]) if window else None
            )
            if set(area.problems) & {"missing", "conflict"}:
                area.actions.append(
                    f"{label} · 같은 시험의 전체 요청과 경보·담당자 수신 기록을 대조하세요."
                )
            areas[key] = area.status
            actions.extend(area.actions)
            notes[key] = area.notes
        result = dict(areas=areas, actions=actions, notes=notes, windows=windows, timing=timing)
        return result, worst_status(areas.values())

    report = feature_review(
        policy,
        project,
        rows,
        deployment,
        POLICY,
        evaluate,
        title="비정상 다운로드 경보 점검",
        rule="files.download.alert",
        question="같은 파일 반복 다운로드와 여러 파일 연속 다운로드가 각각 기준을 넘으면 담당자가 기한 내 경보를 받았는가?",
    )
    for record in report.records:
        for key in record.get("conflicts", {}):
            record["notes"][key].append("같은 산출물의 다른 기록과 충돌해 확인 보류")
        record["details"] = [
            " · ".join([label, OUTCOMES[status], *notes])
            for _, _, label, status, notes in result_rows(record)
        ]
    return report
