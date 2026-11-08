"""文件内容/格式头校验的单元测试。"""

import tempfile
import unittest
from pathlib import Path

from healthguard.magic import check_file, scan_tree

PNG_OK = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"A" * 32 + b"\x00\x00\x00\x00IEND\xaeB`\x82"
ZIP_OK = b"PK\x03\x04" + b"x" * 24 + b"PK\x05\x06" + b"\x00" * 18


class MagicTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_valid_png(self):
        self.assertIsNone(check_file(self.write("ok.png", PNG_OK)))

    def test_truncated_png(self):
        problem = check_file(self.write("cut.png", PNG_OK[:20]))
        self.assertIsNotNone(problem)
        self.assertIn("截断", problem)

    def test_wrong_header(self):
        problem = check_file(self.write("fake.png", b"this is definitely not a png\n"))
        self.assertIsNotNone(problem)
        self.assertIn("文件头不符合", problem)

    def test_empty_file(self):
        problem = check_file(self.write("empty.jpg", b""))
        self.assertIn("0 字节", problem)

    def test_zero_filled(self):
        problem = check_file(self.write("bad.bin", b"\x00" * 8192))
        self.assertIn("0x00", problem)

    def test_unknown_extension_is_ignored(self):
        self.assertIsNone(check_file(self.write("notes.txt", b"hello world\n")))

    def test_zip_and_secondary_magic(self):
        self.assertIsNone(check_file(self.write("a.zip", ZIP_OK)))
        self.assertIsNotNone(check_file(self.write("b.zip", b"PK\x03\x04" + b"x" * 24)))

    def test_wav_requires_riff_and_wave(self):
        self.assertIsNone(check_file(self.write("a.wav", b"RIFF\x24\x00\x00\x00WAVEfmt ")))
        self.assertIsNotNone(check_file(self.write("b.wav", b"RIFF\x24\x00\x00\x00XXXXfmt ")))

    def test_scan_tree_reports_damaged_file(self):
        self.write("broken.pdf", b"%PDF-1.7\nsome content without an end marker")
        findings = scan_tree(self.root, [])
        self.assertTrue(any(item["category"] == "magic" for item in findings))

    def test_scan_tree_honours_excludes(self):
        self.write("skip.png", b"not a png")
        findings = scan_tree(self.root, ["**/skip.png"])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
