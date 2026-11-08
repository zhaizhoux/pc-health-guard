"""文件完整性基线的单元测试。"""

import tempfile
import unittest
from pathlib import Path

from healthguard.config import Config
from healthguard.integrity import build_baseline, compare_baseline, load_baseline, save_baseline


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = Config()
        (self.root / "a.txt").write_text("original content\n", encoding="utf-8")
        (self.root / "b.txt").write_text("keep me\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def messages(self, issues):
        return [item["message"] for item in issues]

    def test_clean_state_has_no_issues(self):
        baseline = build_baseline([self.root], self.cfg)
        self.assertEqual(len(baseline["files"]), 2)
        self.assertEqual(compare_baseline(baseline, [self.root], self.cfg), [])

    def test_content_change_detected(self):
        baseline = build_baseline([self.root], self.cfg)
        # 保持相同字节数，专门验证 SHA-256 变化这一条路径
        (self.root / "a.txt").write_text("tampered content\n", encoding="utf-8")
        issues = compare_baseline(baseline, [self.root], self.cfg)
        self.assertTrue(any("指纹不一致" in item["message"] for item in issues))

    def test_missing_file_detected(self):
        baseline = build_baseline([self.root], self.cfg)
        (self.root / "b.txt").unlink()
        issues = compare_baseline(baseline, [self.root], self.cfg)
        self.assertIn("文件已丢失", self.messages(issues))

    def test_truncation_detected_by_size(self):
        baseline = build_baseline([self.root], self.cfg)
        (self.root / "a.txt").write_bytes(b"x")
        issues = compare_baseline(baseline, [self.root], self.cfg)
        self.assertTrue(any("大小变化" in item["message"] for item in issues))

    def test_new_file_reported_as_low(self):
        baseline = build_baseline([self.root], self.cfg)
        (self.root / "c.txt").write_text("new\n", encoding="utf-8")
        issues = compare_baseline(baseline, [self.root], self.cfg)
        new = [item for item in issues if "新增" in item["message"]]
        self.assertEqual(len(new), 1)
        self.assertEqual(new[0]["severity"], "low")

    def test_excludes_are_respected(self):
        (self.root / "cache.tmp").write_text("noise", encoding="utf-8")
        baseline = build_baseline([self.root], self.cfg)
        self.assertEqual(len(baseline["files"]), 2)

    def test_baseline_round_trip(self):
        baseline = build_baseline([self.root], self.cfg)
        target = self.root / "snapshot.json"
        save_baseline(baseline, target)
        loaded = load_baseline(target)
        self.assertEqual(loaded["files"], baseline["files"])

    def test_hash_computed_by_default(self):
        baseline = build_baseline([self.root], Config())
        for record in baseline["files"].values():
            self.assertIsNotNone(record["sha256"])

    def test_max_file_size_can_skip_hash(self):
        cfg = Config(max_file_mb=0.000001)  # 约 1 字节上限，所有文件都应跳过哈希
        baseline = build_baseline([self.root], cfg)
        for record in baseline["files"].values():
            self.assertTrue(record["skipped"])
            self.assertIsNone(record["sha256"])


if __name__ == "__main__":
    unittest.main()
