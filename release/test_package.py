"""Run from a clean checkout; neither archived outputs nor a Git index are needed."""

from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import package  # noqa: E402


class Packages(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="hipot 임시 ")
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()
        self.files = package.read_files(package.ROOT, package.LIST)

    def test_clean_build_with_only_listed_files(self):
        source = self.temp / "checkout"
        for name, data in self.files.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        for name in ("release/files.txt", "release/package.py"):
            path = source / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes((package.ROOT / name).read_bytes())
        (source / "hipot/.env").write_bytes(b"excluded")
        args = [sys.executable, "-I", "-B", str(source / "release/package.py")]
        subprocess.run(args, cwd=self.temp, check=True, capture_output=True)
        subprocess.run(args + ["--check"], cwd=self.temp, check=True, capture_output=True)
        plugin, full = package.packages(self.files).values()
        self.assertIn(".agents/plugins/marketplace.json", plugin)
        self.assertIn("hipot/.claude-plugin/plugin.json", plugin)
        self.assertFalse(any(p.startswith("moa/") for p in plugin))
        self.assertTrue(all(full["Moa-hipot/" + p] == data for p, data in plugin.items()))
        for filename, data in package.packages(self.files).items():
            result = source / "outputs" / filename
            self.assertEqual(result.read_bytes(), package.archive(data))
            self.assertEqual(result.stat().st_mode & 0o077, 0)

    def test_manual_and_skill_references_are_included(self):
        plugin, _ = package.packages(self.files).values()
        self.assertIn(".claude-plugin/marketplace.json", plugin)
        for name, data in plugin.items():
            if not name.endswith(".md"):
                continue
            for link in re.findall(r"\]\(([^)]+)\)", data.decode()):
                if link.startswith(("https://", "http://")):
                    continue
                path, _, fragment = link.partition("#")
                target = (Path(name).parent / path) if path else Path(name)
                target = str((package.ROOT / target).resolve().relative_to(package.ROOT))
                with self.subTest(source=name, link=link):
                    if not fragment and any(entry.startswith(target + "/") for entry in plugin):
                        continue
                    self.assertTrue(target in plugin, target)
                    if fragment:
                        headings = re.findall(r"^#+ (.+)$", plugin[target].decode(), re.M)
                        anchors = {
                            re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                            for h in headings
                        }
                        self.assertIn(fragment, anchors)

    def test_no_overwrite_and_no_partial_pair_with_existing_conflict(self):
        dest = self.temp / "zips"
        dest.mkdir()
        first, second = package.packages(self.files)
        (dest / second).write_bytes(b"keep")
        args = [sys.executable, "-I", "-B", HERE / "package.py", "--output", dest]
        for flag in (["--check"], []):
            run = subprocess.run(args + flag, capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse((dest / first).exists())
            self.assertEqual((dest / second).read_bytes(), b"keep")

    def test_no_extra_missing_or_changed_entry(self):
        expected = {"hipot/plugin.json": b"ok"}
        for entries in ({}, {**expected, "extra": b""}, {"hipot/plugin.json": b"other"}):
            with self.assertRaises(ValueError):
                package.verify(package.archive(entries), expected)

    def test_different_host_versions_are_rejected(self):
        files = dict(self.files)
        files["hipot/.claude-plugin/plugin.json"] = b'{"name":"hipot","version":"invalid"}'
        with self.assertRaises(ValueError):
            package.packages(files)

    def test_invalid_paths_and_links(self):
        for name in package.REQUIRED:
            path = self.temp / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
        (self.temp / "hipot/link").symlink_to(self.temp / "Makefile")
        manifest = self.temp / "files.txt"
        for invalid in ("hipot/../tmp", "moa/runtime/output", "hipot/.env", "hipot/link"):
            manifest.write_text("\n".join(sorted(package.REQUIRED | {invalid})))
            with self.assertRaises(ValueError):
                package.read_files(self.temp, manifest)


if __name__ == "__main__":
    unittest.main()
