"""Produce and recheck paired browser and transmission records with the offline collector."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import mkdtemp

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from probe_build import HIPOT, PY, prepare, write  # noqa: E402

CASES = {
    "clean": ("clear", 0, 7),
    "api": ("block", 1, 7),
    "mixed": ("block", 2, 6),
    "extra": ("hold", 2, 1),
    "blocked": ("clear", 0, 7),
    "missing": ("clear", 0, 7),
}
TRAFFIC = {
    "clean": ("clear", 0, 2),
    "api": ("block", 1, 2),
    "mixed": ("block", 2, 2),
    "extra": ("hold", 2, 1),
    "blocked": ("block", 1, 2),
    "missing": ("hold", 2, 1),
}


def check_traffic(case, variant):
    for mode in ("--egress", "--parallel"):
        result = subprocess.run(
            PY + [str(HIPOT / "scan.py"), mode, "--json"],
            cwd=case,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.stderr or any(
            s in result.stdout for s in ("HIPOT_PROBE_", "probe-", "__hipot", "127.0.0.1")
        ):
            raise SystemExit("전송 결과 비공개 처리 실패")
        data = json.loads(result.stdout)
        traffic = data.get("checks", data)["egress"]
        if (data["decision"], result.returncode, traffic["checked"]) != TRAFFIC[variant]:
            raise SystemExit("전송 판정 불일치 · " + variant)
        failure = traffic["phases"]["failure"]
        if traffic["tshark"]["status"] != "absent" or traffic["transport"] != "memory":
            raise SystemExit("오프라인 수신 경로 확인 실패")
        expected = [1] if variant == "api" else [2] if variant == "blocked" else [0]
        if (failure["request"], failure["blocked"], failure["receiver"]) != (
            expected,
            variant == "blocked",
            None if variant == "blocked" else expected,
        ):
            raise SystemExit("전송과 수신 구분 실패")
        if variant == "missing" and failure["gaps"] != ["control"]:
            raise SystemExit("대조 요청 누락 처리 실패")
    print(f"모아 외부 전송 연동 · {variant} · {traffic['checked']}/2 · {data['decision']}")


def main():
    runtime = ROOT / "runtime"
    runtime.mkdir(exist_ok=True)
    work = Path(mkdtemp(prefix="browser-probe-", dir=runtime))
    prepare(work, "clean")
    reports = work / "security-reports"
    previews = {}
    for name in (
        "recovery",
        "revocation",
        "sessions",
        "admin",
        "exports",
        "volume",
        "downloads",
        "suspension",
        "restoration",
        "grants",
        "noise",
        "exposure",
        "purposes",
    ):
        preview = work / (name + ".html")
        subprocess.run(
            PY + [str(HIPOT / "review.py"), "--demo-" + name, "--html", str(preview)],
            cwd=work,
            check=True,
            capture_output=True,
            timeout=15,
        )
        previews[name] = preview.read_text(encoding="utf-8")
    fixture = dict(
        previews=previews,
        receipt=(reports / "build-probe.json").read_text(),
        main=(work / "dist/main.js").read_text(),
        chunk=(work / "dist/chunk.js").read_text(),
    )
    env = {
        k: os.environ[k]
        for k in ("HOME", "PATH", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH")
        if k in os.environ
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
    if proc.returncode or proc.stderr or "HIPOT_PROBE_" in proc.stdout:
        raise SystemExit("모아 테스트 빌드 브라우저 검사 중단")
    records = json.loads(proc.stdout)
    if records.keys() != CASES.keys():
        raise SystemExit("미완료 브라우저 검사")
    print(
        "감사 로그 복구·초대 회수·세션 회수·관리자 인증·내보내기·대량 조회 경보·다운로드 경보·일괄 공유 중지·파일 접근 정책 복원·연동 신규 권한 경보·오탐·개인정보 복구·필드 사용 목적 보고서 · 375px와 1000px에서 결과 표시 확인"
    )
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
        with (evidence / "browser-probe.json").open("xb") as stream:
            stream.write(records[variant]["browser"].encode())
        write(evidence / "egress-probe.json", records[variant]["egress"])
        result = subprocess.run(
            PY + [str(HIPOT / "scan.py"), "--browser", "--json"],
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
            or "HIPOT_PROBE_" in result.stdout
        ):
            raise SystemExit("브라우저 판정 불일치 · " + variant)
        surfaces = data["surfaces"]
        if variant == "api" and surfaces["api"]["phases"] != {"success": [], "failure": [1]}:
            raise SystemExit("오류 경로 분리 실패")
        if variant == "mixed" and (
            surfaces["cache"]["complete"] or surfaces["storage"]["server"] != [2]
        ):
            raise SystemExit("누락과 노출 분리 실패")
        if variant == "extra" and "phase" not in data["gaps"]:
            raise SystemExit("범위 밖 요청 확인 실패")
        print(f"모아 브라우저 연동 · {variant} · {checked}/7 · {decision}")
        check_traffic(case, variant)
    print("브라우저 연동 결과", work)


if __name__ == "__main__":
    main()
