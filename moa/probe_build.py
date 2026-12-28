"""Run the Moa renderer with isolated test-only input, then check files with the installed CLI contract."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory, mkdtemp

ROOT = Path(__file__).resolve().parent
GUARD = ROOT.parent / "guard" / "scripts"
PY = [sys.executable, "-I", "-B"]
sys.path[:0] = [str(GUARD), str(ROOT)]
from frontend import FILES, _modules  # noqa: E402
from guard_build import new_probe, probe_for_run  # noqa: E402
from web_check import emit  # noqa: E402

FIELDS = ("MOA_GUIDE", "MOA_SIGNING", "MOA_PRIVATE")
CASES = {
    "clean": ("공개 대조 표식만 전달", [[], [], []]),
    "entry": ("기본 JS", [[1], [], []]),
    "lazy": ("지연 로딩 파일", [[], [2], []]),
    "map": ("소스맵 원본만", [[], [], [1]]),
    "both": ("지연 로딩 파일과 소스맵", [[], [2], [1]]),
}


def write(path, data):
    with path.open("x", encoding="utf-8") as out:
        json.dump(data, out, indent=2)


def render_test(case):
    """This process has no inherited project environment. Check inputs before emitting any bytes."""
    probe = probe_for_run(os.environ["MOA_TEST_RUN"], 2)
    observed = tuple(os.environ[key] for key in FIELDS)
    if observed != probe.values:
        raise ValueError("테스트 입력 확인 실패")
    guide, signing, private = observed
    assets = _modules(
        guide,
        private if case in ("lazy", "both") else None,
        signing if case in ("map", "both") else None,
        annotation=signing if case == "entry" else None,
    )
    outputs = {name: (name, data) for name, data in assets.items()}
    identity = dict(
        project="moa-pilot",
        app="customer",
        environment="development",
        build=1,
        artifact=digest(assets),
        source="moa-probe",
    )
    receipt = probe.receipt(identity, observed, outputs, control="main.js")
    emit(Path("."), assets)
    write(Path("security-reports/build-probe.json"), receipt)


def digest(assets):
    result = sha256()
    for name, data in sorted(assets.items()):
        result.update(name.encode())
        result.update(sha256(data).digest())
    return "moa-" + result.hexdigest()


def prepare(root, case):
    probe = new_probe(2)
    reports = root / "security-reports"
    reports.mkdir()
    env = dict(zip(FIELDS, probe.values), MOA_TEST_RUN=probe.run)
    subprocess.run(
        PY + [str(Path(__file__).resolve()), "--worker", case], cwd=root, env=env, check=True, timeout=15
    )
    # The parent uses the planned file inventory and the actual package on disk.
    files = [dict(id=name, kind=kind) for name, kind in FILES.items()]
    assets = {name: (root / "dist" / name).read_bytes() for name in FILES}
    target = dict(
        app="customer",
        environment="development",
        build=1,
        artifact=digest(assets),
        source="moa-probe",
        run=probe.run,
        rule_version=1,
        files=files,
    )
    write(reports / "deployment.json", dict(project="moa-pilot", targets=[target]))


def verify(case, root):
    label, expected = CASES[case]
    prepare(root, case)
    proc = subprocess.run(
        PY + [str(GUARD / "scan.py"), "--build", "--json"],
        cwd=root,
        capture_output=True,
        text=True,
        timeout=15,
    )
    report = json.loads(proc.stdout)
    server = [f["server"] for f in report["files"]]
    expected_code = int(any(expected))
    if (
        proc.returncode != expected_code
        or proc.stderr
        or report["gaps"]
        or report["checked"] != 3
        or report["decision"] != ("block" if expected_code else "clear")
        or server != expected
        or [f["public"] for f in report["files"]] != [True, False, False]
        or "GUARD_PROBE_" in proc.stdout
        or "probe-" in proc.stdout
    ):
        raise ValueError("빌드 전달 경로 검증 실패")
    print(f"모아 합성 빌드 · {label} · 파일 3/3 · " + ("차단 권고" if expected_code else "서버용 미발견"))


def main(args):
    if len(args) == 2 and args[0] == "--worker" and args[1] in CASES:
        render_test(args[1])
    elif args == ["--example"]:
        runtime = ROOT / "runtime"
        runtime.mkdir(exist_ok=True)
        root = Path(mkdtemp(prefix="probe-", dir=runtime))
        verify("map", root)
        print(root)
    elif not args:
        for case in CASES:
            with TemporaryDirectory(prefix="moa probe ") as temp:
                verify(case, Path(temp))
    else:
        raise SystemExit("사용법 · python3 -I -B moa/probe_build.py [--example]")


if __name__ == "__main__":
    main(sys.argv[1:])
