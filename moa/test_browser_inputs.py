"""The default test target checks the browser evidence boundary without launching Chromium."""

import json
import subprocess

import pytest

import browser_check as checks
from frontend import render


def test_unmatched_receipt_and_unknown_or_repeated_fields_rejected():
    data = dict(receipt="same", cases={key: {} for key in checks.VARIANTS})
    record = json.dumps(data)
    assert checks.validate(record, "same") == data["cases"]
    with pytest.raises(ValueError):
        checks.validate(record, "other")
    with pytest.raises(ValueError):
        checks.validate('{"receipt":"same",' + record[1:], "same")
    for web in (
        {"history": []},
        {"cache": ["sample-2", "sample-2"]},
        {"api": ["MOA_FIXTURE_ONLY_002_END"]},
    ):
        data["cases"]["base"] = web
        with pytest.raises(ValueError, match="브라우저 검사 기록") as error:
            checks.validate(json.dumps(data), "same")
        assert "MOA_FIXTURE_ONLY_" not in str(error.value)


def test_unproven_empty_results_withheld_and_confirmed_evidence_preserved():
    cases = {name: {field: ["sample-2"]} for name, (_, field) in checks.PROBES.items()}
    cases["base"] = {"storage": [], "cache": [], "analytics": ["sample-2"]}
    cases["session"] = {}
    cases["analytics"] = {}
    assert checks.baseline(cases) == {"cache": [], "analytics": ["sample-2"]}
    assert "storage" in cases["base"]


def test_another_build_is_rejected_before_browser_launch():
    with pytest.raises(ValueError, match="브라우저 검사 기록"):
        checks.fixture(render(entry=2), "other", "test")


def test_browser_failure_does_not_print_html_or_claim_empty_coverage(monkeypatch, tmp_path):
    def failed(*args, **kwargs):
        assert b"csrfmiddlewaretoken" in kwargs["input"]
        return subprocess.CompletedProcess([], 1, stdout=b"{}", stderr=kwargs["input"])

    monkeypatch.setattr(checks.subprocess, "run", failed)
    package = tmp_path / "browser/node_modules/playwright-core/package.json"
    package.parent.mkdir(parents=True)
    package.write_text("{}")
    monkeypatch.setattr(checks, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="Chromium 검사 중단") as error:
        checks.measure(render(), "test", "test")
    assert "csrfmiddlewaretoken" not in str(error.value)
    assert "MOA_FIXTURE_ONLY_" not in str(error.value)
