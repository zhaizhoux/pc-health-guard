"""命令行入口。

退出码约定：0 = 无告警，1 = 有中危，2 = 有高危，3 = 用法/配置错误。
便于接入 Windows 计划任务、cron 或 CI。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__, magic
from .config import Config, expand_paths, load_config, state_dir
from .errors import collect_errors, load_state, save_state
from .integrity import build_baseline, compare_baseline, load_baseline, save_baseline
from .report import exit_code, make_report, render_console, save_report
from .system import disk_findings, environment


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="把结构化结果输出到 stdout（JSON）")
    parser.add_argument("--no-report", action="store_true", help="不自动生成报告文件")
    parser.add_argument("--report-dir", default="", help="报告输出目录（默认 ~/.healthguard/reports）")
    parser.add_argument("--quiet", action="store_true", help="不打印终端摘要")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="healthguard",
        description="检测本机报错与文件损坏：日志/事件日志巡检 + 文件完整性基线 + 文件格式校验",
        epilog="示例: healthguard scan --path D:/data --log C:/app/logs",
    )
    parser.add_argument("-c", "--config", default="", help="配置文件路径（JSON）")
    parser.add_argument("--state-dir", default="", help="状态目录（默认 ~/.healthguard）")
    parser.add_argument("--version", action="version", version="pc-health-guard %s" % __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_base = sub.add_parser("baseline", help="建立文件 SHA-256 基线快照")
    p_base.add_argument("--path", action="append", default=[], help="要监控的目录/文件，可重复")
    p_base.add_argument("--output", default="", help="基线文件路径（默认 ~/.healthguard/baseline.json）")
    _add_output_options(p_base)

    p_check = sub.add_parser("check", help="对照基线检查文件丢失/被改写/损坏")
    p_check.add_argument("--path", action="append", default=[], help="覆盖基线中的目录，可重复")
    p_check.add_argument("--baseline", default="", help="基线文件路径")
    p_check.add_argument("--no-magic", action="store_true", help="跳过文件格式头校验")
    p_check.add_argument("--max-issues", type=int, default=500)
    _add_output_options(p_check)

    p_errors = sub.add_parser("errors", help="扫描本机报错（日志文件 + 系统事件日志）")
    p_errors.add_argument("--log", action="append", default=[], help="日志文件或目录，可重复")
    p_errors.add_argument("--hours", type=int, default=0, help="系统事件日志回溯小时数")
    p_errors.add_argument("--no-system", action="store_true", help="不读取系统事件日志")
    p_errors.add_argument("--all", action="store_true", help="忽略增量游标，重扫日志全文")
    p_errors.add_argument("--no-state", action="store_true", help="不读写增量状态")
    _add_output_options(p_errors)

    p_scan = sub.add_parser("scan", help="一键全面巡检（报错 + 完整性 + 格式 + 磁盘）")
    p_scan.add_argument("--path", action="append", default=[], help="文件目录，可重复")
    p_scan.add_argument("--log", action="append", default=[], help="日志文件或目录，可重复")
    p_scan.add_argument("--hours", type=int, default=0, help="系统事件日志回溯小时数")
    p_scan.add_argument("--no-system", action="store_true", help="不读取系统事件日志")
    p_scan.add_argument("--no-errors", action="store_true", help="跳过报错扫描")
    p_scan.add_argument("--no-integrity", action="store_true", help="跳过基线比对")
    p_scan.add_argument("--no-magic", action="store_true", help="跳过文件格式头校验")
    p_scan.add_argument("--no-disk", action="store_true", help="跳过磁盘空间检查")
    p_scan.add_argument("--all", action="store_true", help="忽略增量游标，重扫日志全文")
    p_scan.add_argument("--max-issues", type=int, default=500)
    _add_output_options(p_scan)

    p_magic = sub.add_parser("magic", help="只做文件内容/格式头损坏检查")
    p_magic.add_argument("--path", action="append", default=[], help="目录或单个文件，可重复")
    p_magic.add_argument("--max-issues", type=int, default=500)
    _add_output_options(p_magic)

    return parser


def _paths(values: List[str], defaults: List[str]) -> List[Path]:
    raw = values or defaults
    return expand_paths(list(raw))


def _configure_stdio() -> None:
    """在非 UTF-8 控制台（如 Windows cp1252）中避免中文输出触发 UnicodeEncodeError。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass


def _safe_print(text: str, *, file=None) -> None:
    """安全打印文本，在不支持 UTF-8 且无法 reconfigure 的流上回退替代字符。"""
    target = sys.stdout if file is None else file
    try:
        print(text, file=target)
    except UnicodeEncodeError:
        encoding = getattr(target, "encoding", None) or "utf-8"
        fallback = text.encode(encoding, errors="replace").decode(encoding, errors="replace")
        print(fallback, file=target)


def _emit(args: argparse.Namespace, home: Path, prefix: str, report: Dict[str, object]) -> int:
    saved: Dict[str, str] = {}
    if not getattr(args, "no_report", True):
        directory = Path(args.report_dir).expanduser() if args.report_dir else home / "reports"
        saved = save_report(report, directory, prefix=prefix)
        report["artifacts"] = saved
        _safe_print("[report] %s" % saved["markdown"], file=sys.stderr)
        _safe_print("[report] %s" % saved["json"], file=sys.stderr)
    if getattr(args, "json", False):
        _safe_print(json.dumps(report, ensure_ascii=False, indent=2))
    elif not getattr(args, "quiet", False):
        _safe_print(render_console(report))
    code = exit_code(report)
    _safe_print("[exit] %d (0=正常 1=中危 2=高危)" % code, file=sys.stderr)
    return code


def _notes_for_paths(paths: List[Path]) -> List[str]:
    return ["路径不存在，已跳过: %s" % item for item in paths if not item.exists()]


def cmd_baseline(args, cfg: Config, home: Path) -> int:
    roots = _paths(args.path, cfg.watch_paths)
    if not roots:
        print("错误：请用 --path 指定目录，或在配置文件中设置 watch_paths", file=sys.stderr)
        return 3
    roots = [item for item in roots if item.exists()]
    if not roots:
        print("错误：所有路径都不存在", file=sys.stderr)
        return 3
    baseline = build_baseline(roots, cfg)
    target = Path(args.output).expanduser() if args.output else home / "baseline.json"
    save_baseline(baseline, target)
    if not args.quiet:
        print("[baseline] 已记录 %d 个文件，%d 个无法读取" % (
            len(baseline["files"]), len(baseline["unreadable"])))
        print("[baseline] 保存至 %s" % target)
    print("[exit] 0", file=sys.stderr)
    return 0


def cmd_check(args, cfg: Config, home: Path) -> int:
    baseline_path = Path(args.baseline).expanduser() if args.baseline else home / "baseline.json"
    try:
        baseline = load_baseline(baseline_path)
    except (OSError, ValueError) as exc:
        print("错误：%s" % exc, file=sys.stderr)
        print("请先运行: healthguard baseline --path <目录>", file=sys.stderr)
        return 3
    roots = _paths(args.path, [str(item) for item in baseline.get("roots", [])])
    notes = _notes_for_paths(roots)
    roots = [item for item in roots if item.exists()]
    findings = compare_baseline(baseline, roots, cfg, max_issues=args.max_issues)
    sections = ["文件完整性基线比对"]
    if cfg.check_magic and not args.no_magic:
        sections.append("文件格式头校验")
        for root in roots:
            findings.extend(magic.scan_tree(root, cfg.excludes, max_issues=args.max_issues))
    report = make_report(findings, notes, sections, environment())
    return _emit(args, home, "check", report)


def cmd_errors(args, cfg: Config, home: Path) -> int:
    if args.hours:
        cfg.event_log_hours = args.hours
    state_path = home / "state.json"
    state = {"logs": {}} if args.no_state else load_state(state_path)
    logs = _paths(args.log, cfg.log_paths)
    notes = _notes_for_paths(logs)
    findings, new_state, extra_notes = collect_errors(
        cfg, state, logs, use_system_log=not args.no_system, scan_all=args.all,
    )
    notes.extend(extra_notes)
    if not args.no_state:
        save_state(state_path, new_state)
    sections = ["日志文件报错扫描"]
    if not args.no_system:
        sections.append("系统事件日志")
    report = make_report(findings, notes, sections, environment())
    return _emit(args, home, "errors", report)


def cmd_magic(args, cfg: Config, home: Path) -> int:
    roots = _paths(args.path, cfg.watch_paths)
    if not roots:
        print("错误：请用 --path 指定目录或文件", file=sys.stderr)
        return 3
    notes = _notes_for_paths(roots)
    findings: List[Dict[str, str]] = []
    for root in roots:
        if root.is_file():
            problem = magic.check_file(root)
            if problem:
                findings.append({
                    "severity": "high", "category": "magic",
                    "path": str(root), "message": problem,
                })
        else:
            findings.extend(magic.scan_tree(root, cfg.excludes, max_issues=args.max_issues))
    report = make_report(findings, notes, ["文件内容/格式头校验"], environment())
    return _emit(args, home, "magic", report)


def cmd_scan(args, cfg: Config, home: Path) -> int:
    if args.hours:
        cfg.event_log_hours = args.hours
    findings: List[Dict[str, str]] = []
    notes: List[str] = []
    sections: List[str] = []
    env = environment()
    env["disks"] = []

    if not args.no_errors:
        state_path = home / "state.json"
        state = load_state(state_path)
        logs = _paths(args.log, cfg.log_paths)
        notes.extend(_notes_for_paths(logs))
        log_findings, new_state, extra_notes = collect_errors(
            cfg, state, logs, use_system_log=not args.no_system, scan_all=args.all,
        )
        save_state(state_path, new_state)
        findings.extend(log_findings)
        notes.extend(extra_notes)
        sections.append("本机报错（日志 + 系统事件）")

    roots = _paths(args.path, cfg.watch_paths)
    notes.extend(_notes_for_paths(roots))
    roots = [item for item in roots if item.exists()]

    if not args.no_integrity:
        baseline_path = home / "baseline.json"
        if baseline_path.is_file():
            try:
                baseline = load_baseline(baseline_path)
                findings.extend(compare_baseline(baseline, roots, cfg, max_issues=args.max_issues))
                sections.append("文件完整性基线比对")
            except (OSError, ValueError) as exc:
                notes.append("基线读取失败，已跳过: %s" % exc)
        else:
            notes.append("尚无基线，已跳过完整性比对；运行 healthguard baseline --path <目录> 建立")

    if not args.no_magic and cfg.check_magic:
        for root in roots:
            if root.is_file():
                problem = magic.check_file(root)
                if problem:
                    findings.append({
                        "severity": "high", "category": "magic",
                        "path": str(root), "message": problem,
                    })
            else:
                findings.extend(magic.scan_tree(root, cfg.excludes, max_issues=args.max_issues))
        sections.append("文件格式头校验")

    if not args.no_disk:
        disk_issues, disk_detail = disk_findings()
        findings.extend(disk_issues)
        env["disks"] = disk_detail
        sections.append("磁盘空间")

    report = make_report(findings, notes, sections, env)
    return _emit(args, home, "scan", report)


def main(argv: Optional[List[str]] = None) -> int:
    _configure_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cfg = load_config(args.config)
        home = state_dir(args.state_dir)
    except (OSError, ValueError) as exc:
        _safe_print("配置错误: %s" % exc, file=sys.stderr)
        return 3

    handlers = {
        "baseline": cmd_baseline,
        "check": cmd_check,
        "errors": cmd_errors,
        "magic": cmd_magic,
        "scan": cmd_scan,
    }
    try:
        return handlers[args.command](args, cfg, home)
    except KeyboardInterrupt:
        _safe_print("已中断", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
