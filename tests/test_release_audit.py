"""Release hygiene checks using only temporary, synthetic examples."""

from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "release_audit.py"
SPEC = importlib.util.spec_from_file_location("release_audit", SCRIPT)
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)


class ReleaseAuditTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(TemporaryDirectory()))
        self.folder = self.work / "build with spaces"
        self.folder.mkdir()

    def run_tool(self, *args, folder=None):
        return subprocess.run(
            [sys.executable, "-IB", str(SCRIPT), str(folder or self.folder), *args],
            cwd=self.work, capture_output=True, text=True, check=False, timeout=10,
        )

    def write_file(self, relative, data):
        path = self.folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def test_dry_run_only_counts_metadata(self):
        self.write_file(".env", b"not for sharing")
        with patch.object(reader, "read_text", side_effect=AssertionError("read a file")):
            report, code = reader.audit(self.folder, dry_run=True)
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "inventory")
        self.assertEqual(report["eligible_files"], 1)
        self.assertEqual(report["checked_files"], 0)
        self.assertIsNone(report["findings"])
        self.assertIsNone(report["flagged_files"])
        result = self.run_tool("--dry-run", "--json")
        self.assertEqual(json.loads(result.stdout), report)

    def test_glossary_is_not_an_assignment(self):
        glossary = ROOT / "tests" / "fixtures" / "glossary.txt"
        self.write_file("docs/terms.txt", glossary.read_bytes())
        result = self.run_tool("--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "no_matches")

    def test_counts_per_file_and_per_rule(self):
        self.write_file("service/.env.local", b"PASSWORD=example\nPASSWORD=example")
        self.write_file("settings.json", b'\xef\xbb\xbf{"apiKey":"example","token":"sample"}')
        self.write_file("other/config.yml", b'client_secret: "sample"')
        self.write_file("local.cfg", b"db=postgres://guest:example@db.invalid/test")
        self.write_file("notes.txt", b"-----BEGIN " + b"PRIVATE KEY-----\n")
        result = self.run_tool("--json")
        self.assertEqual(result.returncode, 1, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["flagged_files"], 5)
        self.assertEqual(data["checked_files"], 5)
        self.assertEqual(data["findings"], {
            "environment_file": 1,
            "password_in_url": 1,
            "possible_secret_assignment": 3,
            "private_key_header": 1,
        })

    def test_no_values_urls_or_paths_in_either_output(self):
        self.write_file("unshared-filename/.env", b"db=https://user:private-value@quiet.invalid/")
        for args in [(), ("--json",)]:
            proc = self.run_tool(*args)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("password_in_url", proc.stdout)
            self.assertEqual(proc.stderr, "")
            for fragment in ["unshared-filename", "private-value", "quiet.invalid", str(self.work)]:
                self.assertNotIn(fragment, proc.stdout)

    def test_templates_and_public_urls(self):
        self.write_file(".env.example", (
            b'PASSWORD=""\nAPI_KEY=\nACCESS_TOKEN=\x24{FROM_ENV}\nsecret="  "\n'
            b'API_TOKEN = process.env.API_TOKEN\npassword: null\n'
            b'db=https://user:\x24{PASSWORD}@db.invalid/\nurl=https://example.invalid/help\n'
        ))
        self.assertEqual(self.run_tool().returncode, 0)
        self.write_file(".env.template", b"secret = sample")
        result = json.loads(self.run_tool("--json").stdout)
        self.assertEqual(result["findings"], {"possible_secret_assignment": 1})

    def test_long_whitespace_is_bounded(self):
        self.write_file("settings", b"password=" + b" " * 500_000 + b"\n")
        self.assertEqual(self.run_tool().returncode, 0)

    def test_missing_and_invalid_inputs_do_not_disclose_paths(self):
        file = self.write_file("plain", b"hello")
        for p in [self.work / "missing", file]:
            result = self.run_tool("--json", folder=p)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)["status"], "incomplete")
            self.assertNotIn(str(self.work), result.stdout + result.stderr)

    def test_empty_directory_is_incomplete(self):
        data, code = reader.audit(self.folder)
        self.assertEqual((code, data["skipped"]), (2, {"empty_directory": 1}))

    def test_size_limit_includes_exact_boundary(self):
        self.write_file("accepted", b"A" * reader.MAX_BYTES)
        complete, code = reader.audit(self.folder)
        self.assertEqual((code, complete["checked_files"]), (0, 1))
        with (self.folder / "large").open("wb") as stream:
            stream.truncate(reader.MAX_BYTES + 1)
        partial, code = reader.audit(self.folder, dry_run=True)
        self.assertEqual((code, partial["eligible_files"], partial["skipped"]),
                         (2, 1, {"oversize": 1}))

    def test_rechecking_a_corrected_config(self):
        config = self.write_file("settings.json", b'{"client_secret":"synthetic"}')
        before = self.run_tool("--json")
        self.assertEqual(before.returncode, 1)
        self.assertEqual(json.loads(before.stdout)["flagged_files"], 1)
        config.write_bytes(b'{"client_secret":"\x24{FROM_ENV}"}')
        after = self.run_tool("--json")
        self.assertEqual(after.returncode, 0)
        self.assertEqual(json.loads(after.stdout)["flagged_files"], 0)
        self.assertEqual(self.run_tool("--json").stdout, after.stdout)

    def test_unsupported_files_do_not_silently_pass(self):
        self.write_file("bundle.zip", b"sample")
        self.write_file("data.bin", b"\x00\xff")
        self.write_file("raw", b"\xff")
        self.write_file(".git/config", b"password=example")
        self.write_file(".env", b"")
        with (self.folder / "large").open("wb") as stream:
            stream.truncate(reader.MAX_BYTES + 1)
        proc = self.run_tool("--json")
        data = json.loads(proc.stdout)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(data["flagged_files"], 1)
        self.assertEqual(data["skipped"], {
            "archive": 1, "binary_or_non_utf8": 2, "oversize": 1, "repository_metadata": 1,
        })

    def test_no_execution_and_no_edits(self):
        side_effect = self.work / "ran"
        self.write_file("launcher.py", (
            f"from pathlib import Path\nPath({str(side_effect)!r}).touch()\n".encode()
        ))
        self.write_file("service/config", b"token=example\n")

        def snapshot():
            return {
                p.relative_to(self.work): (
                    sha256(p.read_bytes()).hexdigest() if p.is_file() else None,
                    p.stat().st_mtime_ns, p.stat().st_mode,
                )
                for p in self.work.rglob("*")
            }

        before = snapshot()
        self.assertEqual(self.run_tool("--dry-run").returncode, 0)
        self.assertEqual(self.run_tool("--json").returncode, 1)
        self.assertFalse(side_effect.exists())
        self.assertEqual(snapshot(), before)

    def test_links_do_not_expand_scope(self):
        outside = self.work / "outside"
        outside.mkdir()
        file = outside / "private"
        file.write_bytes(b"token=example")
        try:
            (self.folder / "alias").symlink_to(outside, target_is_directory=True)
            (self.folder / "pointer").symlink_to(file)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symbolic links unavailable: {exc}")
        data, code = reader.audit(self.folder)
        self.assertEqual((code, data["checked_files"], data["skipped"]), (2, 0, {"link": 2}))
        self.assertEqual(reader.audit(self.folder / "alias")[1], 2)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires named pipes")
    def test_special_files_are_never_opened(self):
        os.mkfifo(self.folder / "pipe")
        result = self.run_tool("--json")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["skipped"], {"special_file": 1})

    def test_changed_and_unreadable_files_are_reported(self):
        path = self.write_file("settings", b"sample")
        original = path.stat()
        path.write_bytes(b"modified")
        with self.assertRaises(OSError):
            reader.read_text(path, original)
        with patch.object(reader, "read_text", side_effect=PermissionError("private details")):
            data, code = reader.audit(self.folder)
        self.assertEqual(code, 2)
        self.assertEqual(data["skipped"], {"unreadable_or_changed": 1})
        self.assertNotIn("private details", json.dumps(data))


if __name__ == "__main__":
    unittest.main()
