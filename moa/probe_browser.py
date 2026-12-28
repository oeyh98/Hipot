"""Produce and recheck four redacted browser records with the shared offline collector."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from probe_build import GUARD, PY, prepare, write  # noqa: E402

CASES = {
    "clean": ("clear", 0, 7),
    "api": ("block", 1, 7),
    "mixed": ("block", 2, 6),
    "extra": ("hold", 2, 1),
}


def main():
    runtime = ROOT / "runtime"
    runtime.mkdir(exist_ok=True)
    work = Path(mkdtemp(prefix="browser-probe-", dir=runtime))
    prepare(work, "clean")
    reports = work / "security-reports"
    fixture = dict(
        receipt=(reports / "build-probe.json").read_text(),
        main=(work / "dist/main.js").read_text(),
        chunk=(work / "dist/chunk.js").read_text(),
    )
    env = {
        k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH") if k in os.environ
    }
    proc = subprocess.run(
        ["node", "probe.cjs"],
        cwd=ROOT / "browser",
        input=json.dumps(fixture),
        text=True,
        env=env,
        capture_output=True,
        timeout=90,
    )
    if proc.returncode or proc.stderr or "GUARD_PROBE_" in proc.stdout:
        raise SystemExit("모아 테스트 빌드 브라우저 검사 중단")
    records = json.loads(proc.stdout)
    if records.keys() != CASES.keys():
        raise SystemExit("미완료 브라우저 검사")
    for variant, (decision, code, checked) in CASES.items():
        # Preserve each measurement alongside the exact build it covered.
        case = work / variant
        case.mkdir()
        evidence = case / "security-reports"
        evidence.mkdir()
        dist = case / "dist"
        dist.mkdir()
        for source, target in ((reports, evidence), (work / "dist", dist)):
            for path in source.iterdir():
                with (target / path.name).open("xb") as stream:
                    stream.write(path.read_bytes())
        write(evidence / "browser-probe.json", records[variant])
        result = subprocess.run(
            PY + [str(GUARD / "scan.py"), "--browser", "--json"],
            cwd=case,
            capture_output=True,
            text=True,
            timeout=15,
        )
        data = json.loads(result.stdout)
        if (
            (data["decision"], result.returncode, data["checked"]) != (decision, code, checked)
            or data["build"]["decision"] != "clear"
            or result.stderr
            or "GUARD_PROBE_" in result.stdout
        ):
            raise SystemExit("브라우저 판정 불일치 · " + variant)
        surfaces = data["surfaces"]
        if variant == "api" and surfaces["api"]["phases"] != {"success": [], "failure": [1]}:
            raise SystemExit("오류 경로 분리 실패")
        if variant == "mixed" and (surfaces["cache"]["complete"] or surfaces["storage"]["server"] != [2]):
            raise SystemExit("누락과 노출 분리 실패")
        if variant == "extra" and "phase" not in data["gaps"]:
            raise SystemExit("범위 밖 요청 확인 실패")
        print(f"모아 브라우저 연동 · {variant} · {checked}/7 · {decision}")
    print("브라우저 연동 결과", work)


if __name__ == "__main__":
    main()
