"""Exercise actual Moa builds, then judge the original Guard ledger, never the HTML labels."""

import json
import os
from pathlib import Path
import subprocess

import pytest

from frontend import render
from pilot import GUARD, PY, ROOT, artifact, collect_web, prepare, write
from web_check import emit, inspect_build


@pytest.fixture(scope="module")
def results(report_folder):
    rows = []
    yield rows
    write(report_folder.parent, "web-cases.json", rows)


def run_guard(work, approved, assets, *, batch="test", previous=None, web=None):
    collect_web(work, approved, batch, assets, web=web)
    args = PY + [str(GUARD / "review.py"), "--save-to", str(work / "saved")]
    if previous:
        args += ["--previous", str(previous)]
    proc = subprocess.run(args, cwd=work, text=True, capture_output=True, timeout=20)
    assert proc.returncode == 0, proc.stderr
    (ledger,) = (work / "saved").glob("review-*/ledger.json")
    evidence = work / "security-reports"
    texts = [proc.stdout, proc.stderr, ledger.read_text(), ledger.with_name("report.html").read_text()]
    texts.append(ledger.with_name("report.csv").read_text(encoding="utf-8-sig"))
    texts.extend(file.read_text() for file in evidence.glob("*.json"))
    assert all("MOA_FIXTURE_ONLY_" not in output for output in texts)
    return json.loads(ledger.read_text()), ledger


@pytest.fixture
def approved():
    return json.loads((ROOT / "policy.json").read_text())


@pytest.mark.parametrize(
    "case,label,options,expected",
    [
        ("public", "공개 자료 읽기만 승인", {}, "allowed"),
        ("broad", "공개용 키에 쓰기 권한 추가", {}, "hold"),
        ("entry", "기본 JS에 서버 전용 값", {"entry": 2}, "block"),
        ("map", "소스맵에만 서버 전용 값", {"source_note": 2}, "block"),
        ("lazy", "지연 로딩 파일에만 서버 전용 값", {"chunk": 2}, "block"),
        ("unknown", "용도가 등록되지 않은 값", {"entry": 3}, "hold"),
        ("missing", "배포 목록의 파일 누락", {}, "hold"),
        ("linked", "검사 범위 밖 파일로 연결된 링크", {}, "hold"),
        ("changed", "목록 생성 후 내용 변경", {}, "hold"),
        ("mixed", "기본 JS 누락과 지연 로딩 파일 노출", {"chunk": 2}, "block"),
    ],
)
def test_build_decisions(tmp_path, approved, results, case, label, options, expected):
    assets = render(**options)
    if case == "broad":
        key = approved["keys"][0]
        key["granted"].append(dict(key["granted"][0], operation="write"))
    prepare(tmp_path, approved, "test", assets)
    dist = tmp_path / "dist"
    if case == "linked":
        # Same bytes as the build. Following this link would incorrectly yield a checked result.
        outside = tmp_path / "out-of-scope.js"
        (dist / "chunk.js").rename(outside)
        (dist / "chunk.js").symlink_to(outside)
    elif case == "changed":
        (dist / "chunk.js").write_bytes(b"// newer build")
    elif case in ("missing", "mixed"):
        (dist / "main.js").rename(tmp_path / "not-shipped.js")

    report, _ = run_guard(tmp_path, approved, assets)
    keys = report["keys"]
    issues = keys["findings"]
    partial = case in ("missing", "linked", "changed", "mixed")
    assert report["scope"]["state"] == ("partial" if partial else "complete")
    assert report["scope"]["targets"][0]["checked_files"] == (2 if partial else 3)
    assert "API 응답 미검사" in " ".join(keys["gaps"])
    assert report["project"]["areas"]["01"]["status"] == ("fix" if expected == "block" else "missing")
    assert keys["decision"] == ("block" if expected == "block" else "hold")
    if partial:
        coverage = json.loads((tmp_path / "security-reports/coverage.json").read_text())
        (failed,) = [file for file in coverage["results"][0]["files"] if file["status"] == "failed"]
        reason = {"linked": "unsupported", "changed": "other"}.get(case, "unreadable")
        assert failed["reason"] == reason and "refs" not in failed
        assert "배포 파일 검사 범위 미확정" in keys["gaps"]
    if expected == "block":
        locations = {"entry": "JS", "map": "소스맵", "lazy": "지연 로딩 청크", "mixed": "지연 로딩 청크"}
        (blocked,) = [item for item in issues if item["decision"] == "block"]
        assert blocked["purpose"] == "서버 전용"
        assert blocked["locations"] == [f"배포 파일({locations[case]})"]
        assert "배포 차단" in report["recommendation"]
        assert artifact(assets) != artifact(render())
    elif partial:
        assert all(item["decision"] == "allowed" for item in issues)
        assert len(issues) == (0 if case == "missing" else 1)
    else:
        (finding,) = issues
        assert finding["decision"] == expected
        assert finding["purpose"] == ("용도 미확인" if case == "unknown" else "공개용")
        if case == "broad":
            assert "승인 범위를 넘는 권한(작업)" in finding["reasons"][0]
    decision = issues[0]["decision"] if case in ("public", "broad", "unknown") else keys["decision"]
    results.append((label, decision))


def test_unlisted_file_stops_before_open(tmp_path, monkeypatch, results):
    assets = render()
    emit(tmp_path, assets)
    extra = tmp_path / "dist" / "unlisted.js"
    extra.write_bytes(b"out of scope")
    real_open = os.open

    def guard_open(path, *args, **kwargs):
        assert Path(path).name != extra.name, "검사 목록 밖의 파일을 열 수 없습니다."
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", guard_open)
    with pytest.raises(ValueError, match="배포 목록에 없는"):
        inspect_build(tmp_path, assets)
    results.append(("배포 목록에 없는 파일 추가", "stop"))


def test_removing_marker_does_not_close_without_missing_checks(tmp_path, approved, results):
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    exposed = render(source_note=2)
    prepare(before, approved, "before", exposed)
    old, previous = run_guard(before, approved, exposed, batch="before")
    assert old["keys"]["decision"] == "block"
    clean = render()
    prepare(after, approved, "after", clean)
    new, _ = run_guard(after, approved, clean, batch="after", previous=previous)
    assert new["keys"]["decision"] == "hold"
    assert new["history"]["counts"]["resolved"] == 0
    (item,) = [row for row in new["history"]["items"] if row["topic"] == "web"]
    assert (item["state"], item["event"], item["reason"]) == ("open", "pending", "missing")
    results.append(("소스맵 수정 후 브라우저 근거 누락", item["event"]))
