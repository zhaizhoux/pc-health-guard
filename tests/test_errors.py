"""日志报错扫描与增量游标的单元测试。"""

import tempfile
import unittest
from pathlib import Path

from healthguard.config import Config
from healthguard.errors import iter_log_files, scan_log_files


class ErrorScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = Config()
        self.log = self.root / "app.log"
        self.log.write_text(
            "2026-11-08 10:00:00 INFO service started\n"
            "2026-11-08 10:00:01 ERROR disk read failure on volume D\n"
            "Traceback (most recent call last):\n"
            "2026-11-08 10:00:02 INFO retry ok\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_error_lines_are_found(self):
        findings, state = scan_log_files([self.log], self.cfg, {"logs": {}})
        self.assertGreaterEqual(len(findings), 2)
        self.assertTrue(any("disk read failure" in item["message"] for item in findings))
        self.assertTrue(all(item["category"] == "errors" for item in findings))

    def test_incremental_scan_does_not_repeat(self):
        _, state = scan_log_files([self.log], self.cfg, {"logs": {}})
        second, _ = scan_log_files([self.log], self.cfg, state)
        self.assertEqual(second, [])

    def test_new_error_appended_is_detected(self):
        _, state = scan_log_files([self.log], self.cfg, {"logs": {}})
        with self.log.open("a", encoding="utf-8") as handle:
            handle.write("2026-11-08 10:01:00 FATAL checksum mismatch\n")
        second, _ = scan_log_files([self.log], self.cfg, state)
        self.assertEqual(len(second), 1)
        self.assertEqual(second[0]["severity"], "high")

    def test_scan_all_rescans_from_beginning(self):
        _, state = scan_log_files([self.log], self.cfg, {"logs": {}})
        again, _ = scan_log_files([self.log], self.cfg, state, scan_all=True)
        self.assertGreaterEqual(len(again), 2)

    def test_log_rotation_resets_cursor(self):
        _, state = scan_log_files([self.log], self.cfg, {"logs": {}})
        self.log.write_text("2026-11-08 11:00:00 ERROR fresh file\n", encoding="utf-8")
        findings, _ = scan_log_files([self.log], self.cfg, state)
        self.assertEqual(len(findings), 1)

    def test_directory_discovery_only_picks_log_suffixes(self):
        (self.root / "readme.md").write_text("ERROR should be ignored\n", encoding="utf-8")
        found = iter_log_files([self.root], self.cfg)
        self.assertEqual([item.name for item in found], ["app.log"])


if __name__ == "__main__":
    unittest.main()
