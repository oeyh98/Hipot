"""Bridge only the bundled demo's declared routes and its own independent QA outputs to Guard."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import uuid4
from django.conf import settings
from django.urls import get_resolver
from check_reports import verify

ROOT = settings.BASE
GUARD = ROOT.parent / "guard" / "scripts"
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


def artifact():
    digest = hashlib.sha256()
    for path in sorted([*ROOT.glob("workspace/*.py"), *ROOT.glob("templates/*.html")]):
        digest.update(path.relative_to(ROOT).as_posix().encode())
        digest.update(path.read_bytes())
    return "local-" + digest.hexdigest()[:16]


def write(folder, name, data):
    with (folder / name).open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def review(previous):
    work = Path(tempfile.mkdtemp(prefix="pilot-", dir=ROOT / "runtime"))
    reports = work / "security-reports"
    approved = json.loads((ROOT / "policy.json").read_text())
    target = {k: approved[k] for k in ("app", "build", "environment")}
    target["artifact"] = artifact()
    batch = "local-" + uuid4().hex
    project = approved["project"]
    features = detect()
    print("로컬 앱이 선언한 기능 · " + ", ".join(features), flush=True)
    config = dict(project=project, targets=[dict(target, features=features)])
    subprocess.run(
        PY + [str(GUARD / "initialize.py"), "--stdin"],
        cwd=work,
        input=json.dumps(config),
        text=True,
        check=True,
    )
    for name in ("account", "document", "sharing"):
        metadata = dict(target, project=project, source="moa-tests", run=batch + "-" + name, rule_version=1)
        write(reports, name + "-policy.json", dict(metadata, **approved[name]))
    env = dict(os.environ, MOA_REPORTS=str(reports), MOA_BATCH=batch)

    def suite(path, extra=()):
        return subprocess.run(PY + [str(ROOT / "qa.py"), path, *extra], cwd=ROOT, env=env).returncode

    accounts = suite(
        "test_accounts.py",
        ["-o", "junit_family=xunit1", "--junitxml=" + str(reports / "account-junit.xml")],
    )
    other = suite("test_workspace.py")
    command = PY + [str(GUARD / "review.py"), "--ci-accounts", "--save-to", str(work / "saved")]
    if previous:
        command.extend(["--previous", str(previous)])
    outcome = subprocess.run(command, cwd=work, text=True, capture_output=True)
    print(outcome.stdout, end="")
    print(outcome.stderr, end="", file=sys.stderr)
    print(f"종료 코드 · 계정 테스트 {accounts} · 앱 테스트 {other} · Guard 계정 판정 {outcome.returncode}")
    status = accounts or other or outcome.returncode
    saved = list(work.glob("saved/review-*/report.html"))
    if len(saved) != 1 or not saved[0].with_name("ledger.json").is_file():
        print("모아 검사 결과와 원장을 저장하지 못했습니다.", file=sys.stderr)
        return status or 1
    file = saved[0]
    labelled = file.read_text().replace(
        "GUARD &nbsp; / &nbsp; 제출 자료 검토", "GUARD &nbsp; / &nbsp; 모아 · 로컬 실습 결과"
    )
    write_to = file.with_name("moa-report.html")
    with write_to.open("x", encoding="utf-8") as fp:
        fp.write(labelled)
    print("실습 결과", write_to)
    print("비교용 원장", file.with_name("ledger.json"), flush=True)
    if status:
        return status
    return 0 if verify(GUARD, reports, write_to) else 1
