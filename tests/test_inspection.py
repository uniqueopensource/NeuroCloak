"""Exercise only NeuroCloak's read-only inspection functions."""

from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from neurocloak.binary_poison import (  # noqa: E402
    DECOY_SYMBOLS,
    detect_format,
    scan_decoys,
)

GLOSSARY = ROOT / "tests" / "fixtures" / "glossary.txt"


class HeaderTests(unittest.TestCase):
    def test_elf_prefix(self):
        self.assertEqual(detect_format(b"\x7fELF\x02"), "ELF")

    def test_mz_is_a_hint_even_with_no_other_bytes(self):
        self.assertEqual(detect_format(b"MZ"), "PE")

    def test_mach_o_prefixes(self):
        for prefix in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
            with self.subTest(prefix=prefix):
                self.assertEqual(detect_format(prefix), "MACHO")

    def test_empty_short_and_text(self):
        for data in (b"", b"M", b"\x7fEL", b"\xca\xfe\xba", b"plain text"):
            with self.subTest(data=data):
                self.assertEqual(detect_format(data), "unknown")

    def test_signature_must_be_at_start(self):
        for prefix in (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe"):
            with self.subTest(prefix=prefix):
                self.assertEqual(detect_format(b"prefix " + prefix), "unknown")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.folder / "sample file.txt"

    def scan(self, data):
        self.path.write_bytes(data)
        return scan_decoys(self.path)

    def test_repository_example(self):
        sample = ROOT / "examples" / "sample_target.py"
        self.assertEqual(scan_decoys(sample), {"symbols": [], "strings": [], "marker": False})

    def test_documentation_can_match_a_name_without_a_value(self):
        expected = {"symbols": [], "strings": ["AWS_ACCESS_KEY_ID"], "marker": False}
        self.assertEqual(scan_decoys(GLOSSARY), expected)
        self.assertEqual(scan_decoys(str(GLOSSARY)), expected)

    def test_empty_file(self):
        self.assertEqual(self.scan(b""), {"symbols": [], "strings": [], "marker": False})

    def test_distinct_patterns_in_arbitrary_bytes(self):
        data = b"\x00\xffAWS_ACCESS_KEY_ID\x80\x00" + DECOY_SYMBOLS[0].encode("ascii")
        expected = {
            "symbols": [DECOY_SYMBOLS[0]],
            "strings": ["AWS_ACCESS_KEY_ID"],
            "marker": False,
        }
        self.assertEqual(self.scan(data), expected)

    def test_duplicate_mentions_return_one_entry(self):
        self.assertEqual(self.scan(b"AWS_ACCESS_KEY_ID\n" * 3)["strings"], ["AWS_ACCESS_KEY_ID"])

    def test_matches_are_case_sensitive_substrings(self):
        self.assertEqual(self.scan(b"aws_access_key_id")["strings"], [])
        self.assertEqual(self.scan(b"XAWS_ACCESS_KEY_IDY")["strings"], ["AWS_ACCESS_KEY_ID"])

    def test_marker_is_independent_of_symbols_and_strings(self):
        for marker in (b".neurocloak_decoy", b"NEUROCloak-DECOY-V1"):
            with self.subTest(marker=marker):
                self.assertEqual(self.scan(marker), {"symbols": [], "strings": [], "marker": True})

    def test_source_is_read_as_data_and_left_unchanged(self):
        source = self.folder / "untrusted.py"
        sentinel = self.folder / "ran"
        source.write_text(
            f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n", encoding="utf-8"
        )
        before = sha256(source.read_bytes()).digest()
        mtime = source.stat().st_mtime_ns
        scan_decoys(source)
        self.assertFalse(sentinel.exists())
        self.assertEqual(sha256(source.read_bytes()).digest(), before)
        self.assertEqual(source.stat().st_mtime_ns, mtime)
        self.assertEqual(list(self.folder.iterdir()), [source])

    def test_unreadable_input_does_not_look_like_zero_matches(self):
        for path in (self.path, self.folder):
            with self.subTest(path=path):
                with self.assertRaises(OSError):
                    scan_decoys(path)


if __name__ == "__main__":
    unittest.main()
