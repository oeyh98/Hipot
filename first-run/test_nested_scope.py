"""Reproduce a nested app and its parent using only aggregate counts and synthetic files."""

import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "hipot/scripts"))
import scan  # noqa: E402

PUBLIC = b"export const support = import.meta.env.VITE_SUPPORT_URL;\n"
EXTRA = b"const unused = import.meta.env.VITE_DEMO_PRIVATE_KEY;\n"


def package(folder, web, other):
    (folder / "package.json").write_bytes(b'{"name":"sample","private":true}\n')
    for i in range(other - 1):
        (folder / f"config{i}.json").write_bytes(b"{}\n")
    for i in range(web):
        (folder / f"screen{i}.ts").write_bytes(PUBLIC)
    changed = folder / "screen0.ts"
    changed.write_bytes(PUBLIC + EXTRA)
    return changed


class NestedScope(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="hipot-scope-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.app = self.root / "sample-app"
        self.app.mkdir()
        self.outer = package(self.root, 3, 3)
        self.inner = package(self.app, 64, 2)
        self.addCleanup(os.chdir, Path.cwd())

    def check_scope(self, folder, expected=None):
        os.chdir(folder)
        report, paths = scan.scan(metadata_only=expected is None)
        total, web = (72, 67) if folder == self.root else (66, 64)
        self.assertEqual(report["files"], total)
        self.assertEqual(report["checks"]["public_names"]["selected"], web)
        self.assertEqual(report["candidates"], expected)
        if expected is None:
            self.assertEqual(report["subprojects"]["count"], int(folder == self.root))
            self.assertEqual(report["checks"]["public_names"]["checked"], 0)
            self.assertEqual(report["exit_code"], 0)
        else:
            self.assertEqual(report["checks"]["public_names"]["checked"], web)
            self.assertEqual(report["gaps"], {"tool_missing": 1})
            self.assertEqual(report["exit_code"], 2)
        return {folder / p for p in paths}

    def test_scope_overlap_without_source_reads(self):
        with patch.object(scan.hipot_source, "read_regular", side_effect=AssertionError):
            parent = self.check_scope(self.root)
            nested = self.check_scope(self.app)
        self.assertTrue(nested < parent)
        self.assertEqual(len(parent - nested), 6)
        self.assertEqual(sum(p.suffix in scan.WEB for p in parent - nested), 3)

    @patch.object(scan, "executable", return_value=None)
    def test_app_recheck_does_not_clear_parent(self, _):
        self.check_scope(self.root, 2)
        self.check_scope(self.app, 1)
        self.inner.write_bytes(PUBLIC)
        self.check_scope(self.app, 0)
        self.check_scope(self.root, 1)
        self.outer.write_bytes(PUBLIC)
        self.check_scope(self.root, 0)


if __name__ == "__main__":
    unittest.main()
