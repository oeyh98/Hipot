"""Test only Moa's own anonymous Django responses in an offline, ephemeral Chromium."""

from hashlib import sha256
from html import escape
import json
import os
from pathlib import Path
import re
import subprocess

from django.test import Client

ROOT = Path(__file__).resolve().parent
SURFACES = {
    "ssr": "서버 렌더링",
    "initial": "초기 데이터",
    "api": "API 응답",
    "storage": "브라우저 저장소",
    "cache": "캐시",
    "errors": "오류 보고",
    "analytics": "분석 이벤트",
}
PROBES = {
    "ssr": ("서버 렌더링 HTML", "ssr"),
    "initial": ("초기 JSON 데이터", "initial"),
    "api": ("안내 API 응답", "api"),
    "local": ("LocalStorage", "storage"),
    "session": ("SessionStorage", "storage"),
    "cache": ("Cache Storage", "cache"),
    "errors": ("안내 실패 이벤트", "errors"),
    "analytics": ("안내 열기 이벤트", "analytics"),
}
VARIANTS = {"base", *PROBES, "unknown", "unavailable", "mixed"}
ERROR = "브라우저 검사 기록 또는 실행 정보가 일치하지 않습니다."


def fixture(assets, artifact, run):
    client = Client(HTTP_HOST="127.0.0.1")
    home = client.get("/")
    guide = client.get("/guide.json")
    main = client.get("/assets/main.js")
    chunk = client.get("/assets/chunk.js")
    if not all(response.status_code == 200 for response in (home, guide, main, chunk)):
        raise ValueError(ERROR)
    if main.content != assets["main.js"] or chunk.content != assets["chunk.js"]:
        raise ValueError(ERROR)
    return json.dumps(
        dict(
            artifact=artifact,
            run=run,
            html=home.content.decode(),
            policy=home["Content-Security-Policy"],
            api=guide.content.decode(),
            main=main.content.decode(),
            chunk=chunk.content.decode(),
        ),
        ensure_ascii=False,
    ).encode()


def unique_fields(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError(ERROR)
    return data


def validate(raw, receipt):
    try:
        data = json.loads(raw, object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise ValueError(ERROR) from None
    if not isinstance(data, dict) or data.keys() != {"receipt", "cases"} or data["receipt"] != receipt:
        raise ValueError(ERROR)
    cases = data["cases"]
    if not isinstance(cases, dict) or cases.keys() != VARIANTS:
        raise ValueError(ERROR)
    for web in cases.values():
        if not isinstance(web, dict) or not web.keys() <= SURFACES.keys():
            raise ValueError(ERROR)
        for values in web.values():
            if not isinstance(values, list) or any(
                v not in ("sample-1", "sample-2", "sample-3") for v in values
            ):
                raise ValueError(ERROR)
            if values != sorted(set(values)):
                raise ValueError(ERROR)
    return cases


def baseline(cases):
    """Withhold empty results when a positive control for that surface failed."""
    observed = dict(cases["base"])
    for name, (_, field) in PROBES.items():
        if "sample-2" not in cases[name].get(field, []) and not observed.get(field):
            observed.pop(field, None)
    return observed


def measure(assets, artifact, run):
    data = fixture(assets, artifact, run)
    folder = ROOT / "browser"
    if not (folder / "node_modules/playwright-core/package.json").is_file():
        raise ValueError("모아 브라우저 테스트용 Playwright가 필요합니다. moa/README.md를 확인하세요.")
    env = {
        k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH") if k in os.environ
    }
    try:
        result = subprocess.run(
            ["node", "check.cjs"],
            cwd=folder,
            env=env,
            input=data,
            capture_output=True,
            timeout=90,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Node.js 또는 Chromium 실행 시간과 설치 상태를 확인하세요.") from None
    if result.returncode:
        step = re.fullmatch(rb"moa-stage:([a-z-]{1,30})", result.stderr)
        stage = step[1].decode() if step else "start"
        raise ValueError(f"Chromium 검사 중단 ({stage}). 설치 상태와 실행 권한을 확인하세요.")
    return validate(result.stdout, sha256(data).hexdigest())


def summary(web, labels):
    rows = []
    for name, title in SURFACES.items():
        if name not in web:
            kind, status = "pending", "미검사"
        elif web[name]:
            kind, status = "muted", f"표식 {len(web[name])}개"
        else:
            kind, status = "done", "표식 0개"
        rows.append(f'<li><span>{title}</span><b class="{kind}">{status}</b></li>')
    items = "".join(f'<li><span>{escape(label)}</span><b class="done">일치</b></li>' for label in labels)
    complete = len(web) == len(SURFACES)
    badge = "done" if complete else "pending"
    return (
        '<article class="bundle"><header><span>모아 브라우저 검사</span>'
        f'<strong class="{badge}">{len(web)}/{len(SURFACES)}개 위치 확인</strong></header>'
        "<p>첫 화면의 안내를 열고 성공 응답과 가상 503 오류를 확인했습니다. "
        "오류와 분석 이벤트는 페이지 안에서만 수집했습니다.</p>"
        f'<ul class="checks">{"".join(rows)}</ul>'
        "<small>저장소는 LocalStorage와 SessionStorage, 캐시는 Cache Storage에 한정합니다. "
        "소스와 변경 이력은 별도 검사 대상입니다.</small>"
        + (
            f"<details><summary>별도 가상 사례 {len(labels)}개 기대 결과 일치</summary>"
            f'<ul class="checks">{items}</ul></details>'
            if labels
            else ""
        )
        + "</article>"
    )
