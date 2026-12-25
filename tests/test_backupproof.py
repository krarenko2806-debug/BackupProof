import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
import zipfile

import backupproof as bp


class BackupProofTests(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root = Path(self.t.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "folder").mkdir()
        (self.source / "empty").mkdir()
        (self.source / "folder" / "hello.txt").write_bytes(b"hello world\n")
        (self.source / "zero").write_bytes(b"")
        self.manifest = self.root / "manifest.json"
        self.archive = self.root / "backup.zip"

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = bp.main([str(x) for x in args])
        return code, json.loads(out.getvalue() or err.getvalue())

    def make_manifest(self):
        code, output = self.run_cli("manifest", self.source, "--out", self.manifest)
        self.assertEqual(code, 0, output)

    def make_zip(self):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(self.source / "folder" / "hello.txt", "folder/hello.txt")
            z.write(self.source / "zero", "zero")
            z.writestr("empty/", "")

    def check(self, command, src, code, *opts):
        result, data = self.run_cli(command, src, "--manifest", self.manifest, *opts)
        self.assertEqual(result, code, data)
        return data

    def test_manifest_hash(self):
        self.make_manifest()
        data = json.loads(self.manifest.read_text())
        self.assertEqual(data["files"][0]["sha256"], hashlib.sha256(b"hello world\n").hexdigest())
        self.assertEqual(data["directories"], ["empty", "folder"])

    def test_verify_directory(self):
        self.make_manifest()
        self.assertEqual(self.check("verify", self.source, 0)["actual_files"], 2)

    def test_verify_zip(self):
        self.make_manifest()
        self.make_zip()
        self.check("verify", self.archive, 0)

    def test_restore_zip(self):
        self.make_manifest()
        self.make_zip()
        report = self.check("restore-check", self.archive, 0)
        self.assertEqual(report["temporary_restore"], "verified")
        self.assertTrue(report["temporary_restore_removed"])

    def test_changed_same_size(self):
        self.make_manifest()
        (self.source / "folder" / "hello.txt").write_bytes(b"HELLO WORLD\n")
        self.assertEqual(self.check("verify", self.source, 1)["changed_files"], ["folder/hello.txt"])

    def test_missing_file(self):
        self.make_manifest()
        (self.source / "zero").unlink()
        self.assertEqual(self.check("verify", self.source, 1)["missing_files"], ["zero"])

    def test_extra_file(self):
        self.make_manifest()
        (self.source / "extra").write_bytes(b"extra")
        self.assertEqual(self.check("verify", self.source, 1)["extra_files"], ["extra"])

    def test_missing_empty_directory(self):
        self.make_manifest()
        (self.source / "empty").rmdir()
        self.assertEqual(self.check("verify", self.source, 1)["missing_directories"], ["empty"])

    def test_wrong_archive_content(self):
        self.make_manifest()
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("wrong.txt", "wrong")
        self.check("restore-check", self.archive, 1)

    def test_invalid_zip(self):
        self.make_manifest()
        self.archive.write_bytes(b"not zip")
        self.check("verify", self.archive, 2)

    def test_corrupted_zip_crc(self):
        self.make_manifest()
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_STORED) as z:
            z.writestr("folder/hello.txt", b"hello world\n")
        data = self.archive.read_bytes().replace(b"hello world\n", b"HELLO WORLD\n", 1)
        self.archive.write_bytes(data)
        self.check("verify", self.archive, 2)

    def test_nonportable_paths(self):
        for bad in ("../outside", "/absolute", "C:/drive", "a\\b", "a//b", "CON.txt", "a."):
            with self.subTest(bad=bad):
                with self.assertRaises(bp.InputError):
                    bp.path_name(bad)

    def test_zip_path_validation(self):
        self.make_manifest()
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("../outside", b"bad")
        self.check("restore-check", self.archive, 2)
        self.assertFalse((self.root / "outside").exists())

    def test_zip_symlink(self):
        self.make_manifest()
        item = zipfile.ZipInfo("link")
        item.create_system = 3
        item.external_attr = (stat.S_IFLNK | 0o777) << 16
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr(item, "target")
        self.check("restore-check", self.archive, 2)

    def test_zip_duplicate(self):
        self.make_manifest()
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.archive, "w") as z:
                z.writestr("duplicate", b"1")
                z.writestr("duplicate", b"2")
        self.check("verify", self.archive, 2)

    def test_zip_case_collision(self):
        self.make_manifest()
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("File", b"1")
            z.writestr("file", b"2")
        self.check("verify", self.archive, 2)

    def test_zip_parent_collision(self):
        self.make_manifest()
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("a", b"1")
            z.writestr("a/b", b"2")
        self.check("verify", self.archive, 2)

    def test_directory_symlink(self):
        try:
            (self.source / "link").symlink_to(self.source / "zero")
        except OSError:
            self.skipTest("symlink unsupported by test user")
        code, _ = self.run_cli("manifest", self.source, "--out", self.manifest)
        self.assertEqual(code, 2)

    def test_limit_bytes(self):
        code, _ = self.run_cli("manifest", self.source, "--out", self.manifest, "--max-bytes", 5)
        self.assertEqual(code, 2)

    def test_limit_entries(self):
        code, _ = self.run_cli("manifest", self.source, "--out", self.manifest, "--max-entries", 1)
        self.assertEqual(code, 2)

    def test_manifest_not_overwritten(self):
        self.manifest.write_text("original")
        code, _ = self.run_cli("manifest", self.source, "--out", self.manifest)
        self.assertEqual(code, 2)
        self.assertEqual(self.manifest.read_text(), "original")

    def test_manifest_not_inside_source(self):
        code, _ = self.run_cli("manifest", self.source, "--out", self.source / "manifest.json")
        self.assertEqual(code, 2)

    def test_invalid_manifest(self):
        self.manifest.write_text('{"format":"bad"}')
        self.check("verify", self.source, 2)

    def test_duplicate_manifest_key(self):
        self.manifest.write_text('{"format":"a","format":"b"}')
        self.check("verify", self.source, 2)

    def test_empty_backup(self):
        self.source = self.root / "empty-only"
        self.source.mkdir()
        self.make_manifest()
        self.check("verify", self.source, 0)


if __name__ == "__main__":
    unittest.main()
