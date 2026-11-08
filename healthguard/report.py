"""巡检报告：统一数据结构、终端输出、JSON / Markdown 落盘。"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List

from .config import SEVERITY_ORDER

SEVERITY_LABEL = {"high": "高", "medium": "中", "low": "低", "info": "信息"}
CATEGORY_LABEL = {
    "integrity": "文件完整性",
    "errors": "本机报错",
    "magic": "文件内容",
    "system": "系统状态",
}


def make_report(
    findings: List[Dict[str, str]],
    notes: List[str],
    sections: List[str],
    info: Dict[str, object] | None = None,
) -> Dict[str, object]:
    ordered = sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item.get("severity", "info"), 3),
                          item.get("category", ""), item.get("path", "")),
    )
    counts = {level: 0 for level in SEVERITY_LABEL}
    for item in ordered:
        counts[item.get("severity", "info")] = counts.get(item.get("severity", "info"), 0) + 1
    return {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "sections": sections,
        "summary": {"total": len(ordered), "counts": counts,
                    "has_high": counts.get("high", 0) > 0},
        "environment": info or {},
        "findings": ordered,
        "notes": notes,
    }


def _escape(cell: object) -> str:
    return str(cell or "").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def render_markdown(report: Dict[str, object]) -> str:
    summary = report.get("summary", {}) or {}
    counts = summary.get("counts", {}) or {}
    env = report.get("environment", {}) or {}
    lines: List[str] = [
        "# 本机健康巡检报告",
        "",
        "- 生成时间：%s" % report.get("generated_at", ""),
        "- 检查项：%s" % "、".join(report.get("sections", []) or []),
        "- 结论：**%s**（共 %s 条：高 %s / 中 %s / 低 %s / 信息 %s）" % (
            "发现高危问题" if summary.get("has_high") else "未发现高危问题",
            summary.get("total", 0), counts.get("high", 0), counts.get("medium", 0),
            counts.get("low", 0), counts.get("info", 0),
        ),
        "",
        "## 环境",
        "",
    ]
    for key, value in env.items():
        if isinstance(value, dict):
            lines.append("- **%s**：%s" % (key, json.dumps(value, ensure_ascii=False)))
        elif isinstance(value, list):
            lines.append("- **%s**：" % key)
            for entry in value:
                text = json.dumps(entry, ensure_ascii=False) if isinstance(entry, dict) else str(entry)
                lines.append("  - %s" % text)
        else:
            lines.append("- **%s**：%s" % (key, value))
    lines += ["", "## 发现的问题", ""]
    findings = report.get("findings", []) or []
    if not findings:
        lines += ["本次检查未发现问题。", ""]
    else:
        lines += ["| 级别 | 类别 | 位置 | 说明 | 详情 |",
                  "| --- | --- | --- | --- | --- |"]
        for item in findings:
            level = item.get("severity", "info")
            lines.append("| %s | %s | `%s` | %s | %s |" % (
                SEVERITY_LABEL.get(level, level),
                CATEGORY_LABEL.get(item.get("category", ""), item.get("category", "")),
                _escape(item.get("path", "")),
                _escape(item.get("message", "")),
                _escape(item.get("detail", "")),
            ))
        lines.append("")
    notes = report.get("notes", []) or []
    if notes:
        lines += ["## 说明", ""] + ["- %s" % note for note in notes] + [""]
    lines += [
        "---",
        "",
        "由 pc-health-guard 生成。报告包含本机路径与日志片段，请勿公开分享。",
        "",
    ]
    return "\n".join(lines)


def render_console(report: Dict[str, object], max_lines: int = 25) -> str:
    summary = report.get("summary", {}) or {}
    counts = summary.get("counts", {}) or {}
    lines: List[str] = [
        "=" * 68,
        "本机健康巡检  %s" % report.get("generated_at", ""),
        "检查项: %s" % "、".join(report.get("sections", []) or []),
        "-" * 68,
        "共 %s 条 | 高 %s / 中 %s / 低 %s / 信息 %s" % (
            summary.get("total", 0), counts.get("high", 0), counts.get("medium", 0),
            counts.get("low", 0), counts.get("info", 0),
        ),
    ]
    findings = report.get("findings", []) or []
    if not findings:
        lines.append("未发现问题。")
    for item in findings[:max_lines]:
        lines.append("[%s][%s] %s" % (
            SEVERITY_LABEL.get(item.get("severity", "info"), "?"),
            CATEGORY_LABEL.get(item.get("category", ""), item.get("category", "")),
            item.get("message", ""),
        ))
        lines.append("    %s" % item.get("path", ""))
        if item.get("detail"):
            lines.append("    %s" % item.get("detail"))
    if len(findings) > max_lines:
        lines.append("... 另有 %d 条，详见报告文件。" % (len(findings) - max_lines))
    for note in report.get("notes", []) or []:
        lines.append("说明: %s" % note)
    lines.append("=" * 68)
    return "\n".join(lines)


def save_report(report: Dict[str, object], directory: Path, prefix: str = "scan") -> Dict[str, str]:
    """写出 Markdown 与 JSON，返回格式到路径的映射。"""
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    md_path = directory / ("%s-%s.md" % (prefix, stamp))
    json_path = directory / ("%s-%s.json" % (prefix, stamp))
    md_path.write_text(render_markdown(report), encoding="utf-8")
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"markdown": str(md_path), "json": str(json_path)}


def exit_code(report: Dict[str, object]) -> int:
    counts = (report.get("summary", {}) or {}).get("counts", {}) or {}
    if counts.get("high", 0):
        return 2
    if counts.get("medium", 0):
        return 1
    return 0
