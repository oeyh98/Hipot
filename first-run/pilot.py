"""Package two inert snapshots and a synthetic setup. Check all participant commands."""

import argparse
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile

HERE = Path(__file__).resolve().parent
OUTPUT = HERE.parent / "outputs"
VERSION = json.loads((HERE.parent / "guard/plugin.json").read_bytes())["version"]
PILOT = OUTPUT / f"guard-pilot-{VERSION}.zip"
GUIDE = (HERE / "PILOT.md").read_bytes()
sys.path.insert(0, str(HERE.parent / "guard/scripts"))
from initialize import prepare  # noqa: E402


def release_files():
    with ZipFile(OUTPUT / f"guard-{VERSION}.zip") as release:
        for entry in release.namelist():
            if entry.endswith("/"):
                continue
            path = Path(entry)
            if path.is_absolute() or ".." in path.parts or path.as_posix() != entry:
                raise ValueError("Unexpected path in release")
            data = release.read(entry)
            if data != (HERE.parent / path).read_bytes():
                raise ValueError(f"Release differs from workspace: {entry}")
            yield entry, data


def contents():
    files = {"README.md": GUIDE}
    files.update((f"Guard/{name}", data) for name, data in release_files())
    title = b'export const title = "Paper Shop";\n'
    for folder in ("before", "after"):
        files[f"{folder}/package.json"] = b'{"name":"paper-shop","private":true}\n'
        files[f"{folder}/src/store.js"] = title
    files["before/src/store.js"] += b"const unused = import.meta.env.VITE_DEMO_PRIVATE_KEY;\n"
    targets = [
        dict(
            app=app,
            environment="staging",
            build=42,
            artifact=f"{app}-42",
            features={"web": "used", "accounts": "used", extra: "used"},
        )
        for app, extra in (("customer", "files"), ("admin", "documents"))
    ]
    setup, _ = prepare(dict(project="paper-shop", targets=targets))
    for name, value in setup.items():
        files[f"planning/security-reports/{name}"] = value.encode()
    return files


def check(data, files):
    with TemporaryDirectory(prefix="Guard 실습 ") as tmp, ZipFile(BytesIO(data)) as bundle:
        if sorted(bundle.namelist()) != sorted(files):
            raise ValueError("Unexpected pilot contents")
        for name, content in files.items():
            if bundle.read(name) != content:
                raise ValueError(f"Pilot differs from source: {name}")
        bundle.extractall(tmp)
        commands = [
            ("before", "scan", " --metadata-only"),
            ("before", "scan", ""),
            ("before", "scan", " --locations"),
            ("after", "scan", ""),
            ("planning", "initialize", " --check-inputs"),
        ]
        printed = re.findall(r"```sh\n(.*?)\n```", GUIDE.decode(), re.S)
        if printed != [
            f"(cd {folder} && python3 -I -B ../Guard/guard/scripts/{script}.py{option})"
            for folder, script, option in commands
        ]:
            raise ValueError("Check the participant commands")
        for folder, script, option in commands:
            run = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    f"../Guard/guard/scripts/{script}.py",
                    *option.split(),
                ],
                cwd=Path(tmp) / folder,
                capture_output=True,
                text=True,
                timeout=30,
            )
            output = run.stdout
            if option == " --check-inputs":
                ok = (
                    run.returncode == 1
                    and "증빙 내용 미검토" in output
                    and "배포 파일 목록(files)" in output.splitlines()[1]
                    and "account-junit.xml" in output
                    and "apps/1/ · 입력·파일·연동 담당자" in output
                    and "apps/2/ · 문서 담당자" in output
                    and "paper-shop" not in output
                )
            elif option == " --metadata-only":
                ok = run.returncode == 0 and "범위 집계 완료 · 보안 검사 미실시" in output
            else:
                missing = "Gitleaks 실행 파일 없음" in output
                count = int(folder == "before")
                ok = (
                    run.returncode == (2 if missing else count)
                    and f"후보 {count}건" in output
                    and "공개 환경변수 이름 · 실행 1/1개" in output
                    and ("src/store.js" in output) == bool(option)
                    and "실제 권한·사용 여부는 미확인" in output
                )
            if script == "scan":
                ok = ok and "선택 2개" in output
            if not ok or run.stderr or "VITE_DEMO" in output:
                raise ValueError(f"Unexpected result for {folder}{option}: {output}")
            print(folder + option, run.returncode, output.splitlines()[0])
        extracted = {
            str(p.relative_to(tmp)): p.read_bytes() for p in Path(tmp).rglob("*") if p.is_file()
        }
        if extracted != files:
            raise ValueError("Pilot commands changed the fixture")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify an existing pilot package")
    args = parser.parse_args()
    files = contents()
    if args.check:
        check(PILOT.read_bytes(), files)
        return
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as bundle:
        for name, content in files.items():
            bundle.writestr(name, content)
    check(data.getvalue(), files)
    with PILOT.open("xb") as target:
        target.write(data.getvalue())


if __name__ == "__main__":
    main()
