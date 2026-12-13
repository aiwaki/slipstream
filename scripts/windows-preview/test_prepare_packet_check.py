"""Synthetic archive checks. No system binaries or network access required."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import prepare_packet_check as check


class PrepareTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src, self.ref, self.out = root / "src.zip", root / "ref.zip", root / "out"
        self.shared = {name: name.encode() for name in (
            "WinDivert64.sys", "WinDivert.dll", "winws.exe", "cygwin1.dll",
        )}
        self.reference = {**self.shared, "tls_clienthello_max_ru.bin": b"pattern"}
        self.fixture(self.src, "zapret-v72.9/binaries/windows-x86_64/", self.shared, "UPSTREAM_SHA256")
        self.fixture(self.ref, "bin/", self.reference, "REFERENCE_SHA256")

    def fixture(self, path, prefix, files, pin):
        with zipfile.ZipFile(path, "w") as archive:
            for name, data in files.items():
                archive.writestr(prefix + name, data)
            archive.writestr("../outside", b"ignored")
            archive.writestr(prefix + "extra.cmd", b"ignored")
        self.enterContext(patch.object(check, pin, hashlib.sha256(path.read_bytes()).hexdigest()))

    def test_only_five_verified_files_and_no_reuse(self):
        check.prepare(self.src, self.ref, self.out)
        self.assertEqual({p.name: p.read_bytes() for p in self.out.iterdir()}, self.reference)
        self.assertFalse((self.out.parent / "outside").exists())
        marker = self.out / "winws.exe"
        marker.write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            check.prepare(self.src, self.ref, self.out)
        self.assertEqual(marker.read_bytes(), b"keep")

    def test_both_pins_checked_before_parsing(self):
        for path in (self.src, self.ref):
            raw = path.read_bytes()
            path.write_bytes(raw + b"changed")
            with patch.object(zipfile, "ZipFile", side_effect=AssertionError):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    check.prepare(self.src, self.ref, self.out)
            self.assertFalse(self.out.exists())
            path.write_bytes(raw)

    def test_each_shared_file_must_match_and_pattern_is_required(self):
        for name in self.reference:
            with self.subTest(name=name):
                files = self.reference.copy()
                if name in self.shared:
                    files[name] = b"different"
                else:
                    del files[name]
                self.fixture(self.ref, "bin/", files, "REFERENCE_SHA256")
                with self.assertRaisesRegex(ValueError, name):
                    check.prepare(self.src, self.ref, self.out)
                self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
