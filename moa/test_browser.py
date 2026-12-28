"""Judge fresh browser observations using the same hipot command as the build tests."""

import json
import os
import pytest

from browser_check import PROBES, SURFACES, VARIANTS
from frontend import render
from pilot import ROOT, artifact, prepare, write
from test_frontend import run_hipot


@pytest.fixture(scope="module")
def runs(report_folder):
    raw = (report_folder.parent / "browser.json").read_text()
    assert "MOA_FIXTURE_ONLY_" not in raw and "csrfmiddlewaretoken" not in raw
    data = json.loads(raw)
    assert data["artifact"] == artifact(render())
    assert data["run"] == os.environ["MOA_BATCH"] + "-web"
    assert set(data["cases"]) == VARIANTS
    return data["cases"]


@pytest.fixture(scope="module")
def labels(report_folder):
    items = []
    yield items
    write(report_folder.parent, "browser-cases.json", items)


def test_only_baseline_reaches_project(runs, report_folder):
    (result,) = json.loads((report_folder / "coverage.json").read_text())["results"]
    assert result["artifact"] == artifact(render())
    assert result["run"] == os.environ["MOA_BATCH"] + "-web"
    expected = {key: ["sample-1"] if key == "api" else [] for key in SURFACES}
    assert result["web"] == runs["base"] == expected
    assert all(b"MOA_FIXTURE_ONLY_" not in path.read_bytes() for path in report_folder.glob("*.json"))


@pytest.mark.parametrize("name", [*PROBES, "unknown", "unavailable", "mixed"])
def test_isolated_observations(tmp_path, runs, labels, name):
    assets = render()
    approved = json.loads((ROOT / "policy.json").read_text())
    prepare(tmp_path, approved, "browser-test", assets)
    observed = runs[name]
    report, _ = run_hipot(tmp_path, approved, assets, web=observed, batch="browser-test")
    keys = report["keys"]
    gaps = " ".join(keys["gaps"])
    (surface,) = keys["surfaces"]
    assert surface["browser"] == {k: len(observed[k]) if k in observed else None for k in SURFACES}
    assert "저장소 이력 미검사" in gaps
    expected = {k: list(values) for k, values in runs["base"].items()}
    if name in ("unavailable", "mixed"):
        del expected["cache"]
        assert "캐시 미검사" in gaps
    else:
        assert all(f"{label} 미검사" not in gaps for label in SURFACES.values())
    if name == "unknown":
        expected["api"].append("sample-3")
        assert keys["decision"] == "hold"
        (unknown,) = [f for f in keys["findings"] if f["purpose"] == "용도 미확인"]
        assert unknown["decision"] == "hold" and unknown["locations"] == ["API 응답"]
        label = "용도 미등록 표식이 API에 전달되면 보류"
    elif name == "unavailable":
        assert keys["decision"] == "hold" and len(keys["findings"]) == 1
        label = "캐시를 읽지 못하면 미검사로 표시"
    else:
        channel, field = PROBES["analytics" if name == "mixed" else name]
        expected[field].append("sample-2")
        assert keys["decision"] == "block"
        assert report["project"]["areas"]["01"]["status"] == "fix"
        (blocked,) = [f for f in keys["findings"] if f["decision"] == "block"]
        assert blocked["locations"] == [SURFACES[field]]
        assert blocked["purpose"] == "서버 전용"
        label = (
            "캐시 미검사와 분석 이벤트 노출이 겹쳐도 차단"
            if name == "mixed"
            else f"{channel}에만 서버 전용 값이 있으면 차단"
        )
    assert observed == expected
    labels.append(label)
