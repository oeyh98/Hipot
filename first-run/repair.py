"""Build or verify the offline Paper Shop repair exercise from the current Guard ZIP."""

import argparse
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pilot  # noqa: E402
import practice  # noqa: E402

TARGET = pilot.OUTPUT / f"guard-repair-{pilot.VERSION}.zip"


def contents():
    files = {
        "README.md": (HERE / "REPAIR.md").read_bytes(),
        "practice.py": (HERE / "practice.py").read_bytes(),
    }
    files.update((f"shop/{name}", data) for name, data in practice.SHOP.items())
    for name, data in pilot.release_files():
        if name == "guard/plugin.json" or name.startswith("guard/scripts/"):
            files[name] = data
    if "guard/scripts/scan.py" not in files or "guard/plugin.json" not in files:
        raise ValueError("Guard source scanner missing")
    return files


def verify(data, files):
    with ZipFile(BytesIO(data)) as package:
        if sorted(package.namelist()) != sorted(files) or any(
            package.read(name) != data for name, data in files.items()
        ):
            raise ValueError("Exercise files differ from sources")


def build(files):
    data = BytesIO()
    with ZipFile(data, "w", ZIP_DEFLATED) as package:
        for name, content in files.items():
            package.writestr(name, content)
    return data.getvalue()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    files = contents()
    data = TARGET.read_bytes() if args.check else build(files)
    verify(data, files)
    if not args.check:
        with TARGET.open("xb") as output:
            output.write(data)
    print(f"{TARGET.name} · {len(files)} files OK")
