"""Bridge only the bundled demo's declared routes and its own independent QA outputs to hipot."""

import hashlib
from html import escape
from functools import partial
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import uuid4
from django.conf import settings
from django.urls import get_resolver
from frontend import render
from web_check import emit, inspect_build

ROOT = settings.BASE
HIPOT = ROOT.parent / "hipot" / "scripts"
PY = [sys.executable, "-I", "-B"]


def detect():
    # Only the routes of this local project. Unknown features stay unconfirmed.
    names = {p.name for p in get_resolver().url_patterns}
    rules = {
        "web": {"home"},
        "accounts": {"join", "login", "invite"},
        "documents": {"quote"},
        "input": {"join"},
        "files": {"upload", "download", "visibility"},
    }
    return {feature: "used" for feature, routes in rules.items() if routes <= names}


def artifact(assets):
    digest = hashlib.sha256()
    for path in sorted([*ROOT.glob("workspace/*.py"), *ROOT.glob("templates/*.html")]):
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    for name, raw in sorted(assets.items()):
        digest.update(name.encode())
        digest.update(hashlib.sha256(raw).digest())
    return "local-" + digest.hexdigest()[:16]


def write(folder, name, data):
    with (folder / name).open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def prepare(work, approved, batch, assets):
    target = {k: approved[k] for k in ("app", "build", "environment")}
    target["artifact"] = artifact(assets)
    features = detect()
    print("로컬 앱이 선언한 기능 · " + ", ".join(features), flush=True)
    release = dict(
        target,
        features=features,
        files=emit(work, assets),
        source="moa-build",
        run=batch + "-web",
        rule_version=1,
    )
    config = dict(project=approved["project"], targets=[release])
    subprocess.run(
        PY + [str(HIPOT / "initialize.py"), "--stdin"],
        cwd=work,
        input=json.dumps(config),
        text=True,
        check=True,
    )
    return target


def collect_web(work, approved, batch, assets, *, web=None):
    # Only attach observed browser surfaces. Unmeasured fields stay absent.
    result = dict(
        app="customer",
        environment="development",
        build=1,
        artifact=artifact(assets),
        rule_version=1,
        source="moa-build",
        run=batch + "-web",
        files=inspect_build(work, assets),
    )
    if web is not None:
        result["web"] = web
    reports = work / "security-reports"
    write(reports, "coverage.json", dict(project="moa-pilot", results=[result]))
    write(reports, "key-policy.json", dict(project=approved["project"], keys=approved["keys"]))
    checked = sum(item["status"] == "checked" for item in result["files"])
    print(f"모아 빌드 · 실습 표식 검사 {checked}/{len(result['files'])}개 파일", flush=True)


def web_summary(work):
    rows = json.loads((work / "web-cases.json").read_text(encoding="utf-8"))
    outcomes = {
        "allowed": ("설정 권한은 승인 범위 내", "done"),
        "hold": ("보류", "pending"),
        "block": ("차단", "urgent"),
        "stop": ("검사 중지", "pending"),
        "pending": ("해결 보류", "pending"),
    }
    items = "".join(
        f'<li><span>{escape(label)}</span><b class="{outcomes[code][1]}">{outcomes[code][0]}</b></li>'
        for label, code in rows
    )
    return (
        '<article class="bundle"><header><span>모아 빌드 회귀 검사</span>'
        f'<strong class="done">{len(rows)}개 기대 결과 일치</strong></header>'
        "<p>아래는 별도 실습 빌드에서 확인한 판정입니다. 기본 빌드의 배포 판단과 구분해 주세요.</p>"
        f'<ul class="checks">{items}</ul>'
        "<small>가상 표식만 검사했습니다. 공개용 키의 설정 권한이 승인 범위 안에 있어도 소스 검토 등 누락된 근거가 있으면 "
        "전체 배포는 보류합니다.</small></article>"
    )


def review(previous, *, browser=False):
    from browser_check import baseline, measure, summary
    from check_reports import verify
    from hipot_parallel import execute

    work = Path(tempfile.mkdtemp(prefix="pilot-", dir=ROOT / "runtime"))
    reports = work / "security-reports"
    approved = json.loads((ROOT / "policy.json").read_text())
    batch = "local-" + uuid4().hex
    project = approved["project"]
    assets = render()
    target = prepare(work, approved, batch, assets)
    observed = None
    if browser:
        try:
            print("모아 브라우저 · 격리된 Chromium에서 안내 화면과 오류 경로 검사", flush=True)
            run = batch + "-web"
            build = artifact(assets)
            cases = measure(assets, build, run)
            if build != artifact(assets) or any(
                f["status"] != "checked" for f in inspect_build(work, assets)
            ):
                raise ValueError("브라우저 검사 중 빌드가 변경됐습니다.")
            write(work, "browser.json", dict(artifact=build, run=run, cases=cases))
            observed = baseline(cases)
            print(f"모아 브라우저 · 기본 화면 {len(observed)}/7개 위치 확인", flush=True)
        except ValueError as error:
            print(f"{error} 브라우저 근거를 제출하지 않습니다.", file=sys.stderr)
    collect_web(work, approved, batch, assets, web=observed)
    for name in ("account", "document", "sharing"):
        metadata = dict(target, project=project, source="moa-tests", run=batch + "-" + name, rule_version=1)
        write(reports, name + "-policy.json", dict(metadata, **approved[name]))
    env = dict(os.environ, MOA_REPORTS=str(reports), MOA_BATCH=batch)

    def suite(path, extra=()):
        # Each pytest process has its own in-memory DB. Buffer logs so lines never interleave.
        return subprocess.run(
            PY + [str(ROOT / "qa.py"), path, *extra],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

    account_job = partial(
        suite,
        "test_accounts.py",
        [
            "--tb=no",
            "--show-capture=no",
            "-o",
            "junit_family=xunit1",
            "--junitxml=" + str(reports / "account-junit.xml"),
        ],
    )
    jobs = {
        "계정": account_job,
        "앱": partial(suite, "test_workspace.py", ["test_browser_inputs.py"]),
        "웹 빌드": partial(suite, "test_frontend.py"),
    }
    print("모아 병렬 검사 · 계정, 앱, 웹 빌드", flush=True)
    runs = execute(jobs)
    # Browser assertions read all published JSON. Finish the parallel writers first.
    if observed is not None:
        runs.update(execute({"브라우저": partial(suite, "test_browser.py")}))
    codes = {}
    for name, process in runs.items():
        if process is None:
            print(f"{name} 검사 실행 오류 또는 시간 초과", file=sys.stderr)
            codes[name] = 2
        else:
            print(process.stdout, end="")
            print(process.stderr, end="", file=sys.stderr)
            codes[name] = process.returncode
    accounts, other, web = codes["계정"], codes["앱"], codes["웹 빌드"]
    browser_code = codes.get("브라우저", int(browser))
    command = PY + [str(HIPOT / "review.py"), "--ci-accounts", "--save-to", str(work / "saved")]
    if previous:
        command.extend(["--previous", str(previous)])
    outcome = subprocess.run(command, cwd=work, text=True, capture_output=True)
    print(outcome.stdout, end="")
    print(outcome.stderr, end="", file=sys.stderr)
    print(
        f"종료 코드 · 계정 {accounts} · 앱 {other} · 웹 빌드 {web} · "
        f"브라우저 {browser_code if browser else '미실시'} · hipot 계정 판정 {outcome.returncode}"
    )
    status = accounts or other or web or browser_code or outcome.returncode
    saved = list(work.glob("saved/review-*/report.html"))
    if len(saved) != 1 or not all(
        saved[0].with_name(name).is_file() for name in ("ledger.json", "report.csv")
    ):
        print("모아 검사 결과와 원장을 저장하지 못했습니다.", file=sys.stderr)
        return status or 1
    file = saved[0]
    labelled = file.read_text().replace(
        "HIPOT &nbsp; / &nbsp; 제출 자료 검토", "HIPOT &nbsp; / &nbsp; 모아 · 로컬 실습 결과"
    )
    if not web:
        labelled = labelled.replace("</section>", "</section>" + web_summary(work), 1)
    if observed is not None:
        labels = [] if browser_code else json.loads((work / "browser-cases.json").read_text())
        labelled = labelled.replace("</section>", "</section>" + summary(observed, labels), 1)
    if browser_code:
        labelled = labelled.replace(
            "</section>",
            '</section><article><strong class="urgent">브라우저 검사 실패 · 결과 확인 필요</strong></article>',
            1,
        )
    write_to = file.with_name("moa-report.html")
    with write_to.open("x", encoding="utf-8") as fp:
        fp.write(labelled)
    print("실습 결과", write_to)
    print("기본 빌드 CSV", file.with_name("report.csv"))
    print("비교용 원장", file.with_name("ledger.json"), flush=True)
    if status:
        return status
    return 0 if verify(HIPOT, reports, write_to, browser=browser) else 1
