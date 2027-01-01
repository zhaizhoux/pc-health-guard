"""报告生成与退出码的单元测试。"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from healthguard.cli import _safe_print

from healthguard.report import (
    exit_code,
    make_report,
    render_console,
    render_markdown,
    save_report,
)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.findings = [
            {"severity": "low", "category": "integrity", "path": "c.txt",
             "message": "新增文件", "detail": ""},
            {"severity": "high", "category": "magic", "path": "a.png",
             "message": "文件头损坏", "detail": "bad | header"},
        ]
        self.report = make_report(self.findings, ["示例说明"], ["文件完整性"], {"system": "test"})

    def test_sorted_by_severity(self):
        self.assertEqual(self.report["findings"][0]["severity"], "high")
        self.assertEqual(self.report["summary"]["counts"]["high"], 1)

    def test_markdown_contains_table_and_escapes_pipe(self):
        md = render_markdown(self.report)
        self.assertIn("| 级别 | 类别 | 位置 | 说明 | 详情 |", md)
        self.assertIn("bad \\| header", md)
        self.assertIn("文件头损坏", md)

    def test_console_and_exit_code(self):
        self.assertIn("本机健康巡检", render_console(self.report))
        self.assertEqual(exit_code(self.report), 2)
        self.assertEqual(exit_code(make_report([], [], [])), 0)

    def test_save_report_writes_valid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = save_report(self.report, Path(tmp))
            data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(data["summary"]["total"], 2)
            self.assertTrue(Path(paths["markdown"]).is_file())

    def test_safe_print_handles_narrow_encoding_stream(self):
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
        _safe_print(render_console(self.report), file=stream)
        stream.flush()
        output = raw.getvalue().decode("cp1252")
        self.assertIn("=" * 68, output)

    def test_cli_magic_succeeds_under_cp1252_io_encoding(self):
        repo_root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        proc = subprocess.run(
            [sys.executable, "-m", "healthguard", "magic", "--path", "examples", "--no-report"],
            cwd=str(repo_root),
            env=env,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
