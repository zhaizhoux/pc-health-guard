"""本机报错采集：日志文件增量扫描 + 系统事件日志。

Windows 通过 PowerShell Get-WinEvent 读取 Application/System 的「严重/错误」事件；
Linux 尝试 journalctl；两者都不可用时自动降级为纯日志文件扫描。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import Config, is_excluded

MAX_BYTES_PER_LOG = 8 * 1024 * 1024  # 首次扫描时只看每个日志文件的最后 8 MiB
MESSAGE_LIMIT = 240

_POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$since = (Get-Date).AddHours(-{hours})
$events = Get-WinEvent -FilterHashtable @{{LogName=@('Application','System'); Level=@(1,2); StartTime=$since}} -MaxEvents {limit}
$result = @()
foreach ($e in $events) {{
    $m = [string]$e.Message
    $m = $m -replace '\s+', ' '
    if ($m.Length -gt {msg_limit}) {{ $m = $m.Substring(0, {msg_limit}) + '...' }}
    $result += [pscustomobject]@{{
        time     = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        level    = [string]$e.LevelDisplayName
        log      = [string]$e.LogName
        provider = [string]$e.ProviderName
        id       = [int]$e.Id
        message  = $m
    }}
}}
if ($result.Count -gt 0) {{ $result | ConvertTo-Json -Compress -Depth 3 }}
"""


def load_state(path: Path) -> Dict[str, object]:
    if not path.is_file():
        return {"logs": {}}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and isinstance(data.get("logs"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"logs": {}}


def save_state(path: Path, state: Dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(state, handle, ensure_ascii=False, indent=2)


def _compile_patterns(patterns: List[str]) -> List[re.Pattern]:
    compiled = []
    for item in patterns or []:
        try:
            compiled.append(re.compile(item))
        except re.error:
            continue
    return compiled


def iter_log_files(paths: List[Path], cfg: Config) -> List[Path]:
    found: List[Path] = []
    suffixes = tuple(item.lower() for item in cfg.log_suffixes)
    seen = set()
    for path in paths:
        candidates: List[Path] = []
        if path.is_file():
            candidates.append(path)
        elif path.is_dir():
            for dirpath, dirnames, filenames in os.walk(path):
                base = Path(dirpath)
                try:
                    rel_dir = base.relative_to(path).as_posix()
                except ValueError:
                    rel_dir = ""
                dirnames[:] = [
                    name for name in dirnames
                    if not is_excluded((rel_dir + "/" + name).lstrip("/"), cfg.excludes)
                ]
                for name in filenames:
                    if not name.lower().endswith(suffixes):
                        continue
                    full = base / name
                    rel = (rel_dir + "/" + name).lstrip("/")
                    if is_excluded(rel, cfg.excludes):
                        continue
                    candidates.append(full)
        for item in candidates:
            key = os.path.normcase(os.path.abspath(str(item)))
            if key not in seen:
                seen.add(key)
                found.append(item)
    return found


def scan_log_files(
    paths: List[Path],
    cfg: Config,
    state: Dict[str, object],
    scan_all: bool = False,
) -> Tuple[List[Dict[str, str]], Dict[str, object]]:
    """增量扫描日志中的报错行，返回 (findings, 新状态)。"""
    findings: List[Dict[str, str]] = []
    patterns = _compile_patterns(cfg.error_patterns)
    logs_state = state.get("logs", {})
    if not isinstance(logs_state, dict):
        logs_state = {}
    # 保留未处理文件的旧状态，避免达到上限时丢失增量游标
    new_logs: Dict[str, object] = dict(logs_state)

    for full in iter_log_files(paths, cfg):
        if len(findings) >= cfg.max_matches:
            break
        key = os.path.normcase(os.path.abspath(str(full)))
        previous = logs_state.get(key, {}) if isinstance(logs_state.get(key, {}), dict) else {}
        try:
            size = full.stat().st_size
        except OSError as exc:
            new_logs[key] = previous
            findings.append({
                "severity": "medium", "category": "errors", "path": str(full),
                "message": "日志文件无法读取", "detail": str(exc),
            })
            continue

        offset = 0 if scan_all else int(previous.get("offset", 0) or 0)
        line_no = int(previous.get("lines", 0) or 0)
        if offset > size:  # 日志被轮转/清空
            offset, line_no = 0, 0
        if not scan_all and offset == 0 and size > MAX_BYTES_PER_LOG:
            offset = size - MAX_BYTES_PER_LOG

        matched = 0
        position = offset
        try:
            with full.open("rb") as handle:
                handle.seek(offset)
                if offset > 0:
                    # 只有光标确实落在半行中间时才丢弃，否则会吞掉追加进来的第一行
                    handle.seek(offset - 1)
                    previous_byte = handle.read(1)
                    if previous_byte not in (b"\n", b"\r"):
                        handle.readline()
                while True:
                    raw = handle.readline()
                    if not raw:
                        break
                    line_no += 1
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line or not patterns:
                        continue
                    hit = next((item for item in patterns if item.search(line)), None)
                    if hit is None:
                        continue
                    snippet = line.strip()[:MESSAGE_LIMIT]
                    upper = snippet.upper()
                    severity = "high" if re.search(r"\b(FATAL|CRITICAL|PANIC|SEVERE)\b", upper) else "medium"
                    findings.append({
                        "severity": severity,
                        "category": "errors",
                        "path": "%s:%d" % (full, line_no),
                        "message": "日志报错: %s" % snippet,
                        "detail": "匹配规则 %s" % hit.pattern,
                    })
                    matched += 1
                    if len(findings) >= cfg.max_matches:
                        break
                position = handle.tell()
        except OSError as exc:
            findings.append({
                "severity": "medium", "category": "errors", "path": str(full),
                "message": "日志文件读取中断", "detail": str(exc),
            })
            position = size
        new_logs[key] = {"offset": position, "lines": line_no, "size": size, "last_matches": matched}

    return findings, {"logs": new_logs, "updated_at": datetime.now().astimezone().isoformat(timespec="seconds")}


def windows_event_errors(hours: int, limit: int) -> Tuple[List[Dict[str, str]], Optional[str]]:
    """读取 Windows 事件日志中的严重/错误事件。返回 (findings, 说明)。"""
    if sys.platform != "win32":
        return [], None
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return [], "未找到 PowerShell，跳过 Windows 事件日志采集"
    script = _POWERSHELL_SCRIPT.format(hours=int(hours), limit=int(limit), msg_limit=MESSAGE_LIMIT)
    try:
        completed = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], "读取 Windows 事件日志失败: %s" % exc
    text = completed.stdout.decode("utf-8", errors="replace").strip()
    if not text:
        return [], "最近 %d 小时未在 Application/System 事件日志中取到错误事件（或权限不足）" % hours
    try:
        payload = json.loads(text)
    except ValueError as exc:
        return [], "事件日志输出解析失败: %s" % exc
    records = payload if isinstance(payload, list) else [payload]
    findings: List[Dict[str, str]] = []
    for item in records[:limit]:
        if not isinstance(item, dict):
            continue
        level = str(item.get("level") or "Error")
        body = str(item.get("message", "")).strip()
        if not body:  # 无描述的事件（部分提供程序不写入 Message）信息量太低，跳过
            continue
        severity = "high" if level.lower().startswith(("critical", "严重")) else "medium"
        findings.append({
            "severity": severity,
            "category": "errors",
            "path": "%s / %s / EventID %s" % (item.get("log", ""), item.get("provider", ""), item.get("id", "")),
            "message": "[%s] %s %s" % (level, item.get("time", ""), body),
            "detail": "来源: Windows 事件日志",
        })
    return findings, None


def linux_journal_errors(hours: int, limit: int) -> Tuple[List[Dict[str, str]], Optional[str]]:
    if sys.platform != "linux" or not shutil.which("journalctl"):
        return [], None
    try:
        completed = subprocess.run(
            ["journalctl", "-p", "err", "--since", "-%dh" % hours,
             "--no-pager", "-o", "short-iso", "-n", str(limit)],
            capture_output=True, timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return [], "读取 journalctl 失败: %s" % exc
    text = completed.stdout.decode("utf-8", errors="replace").strip()
    if not text or text.startswith("-- No entries --"):
        return [], None
    return [{
        "severity": "medium", "category": "errors", "path": "journalctl",
        "message": "系统日志: " + line.strip()[:MESSAGE_LIMIT],
        "detail": "来源: systemd journal",
    } for line in text.splitlines()[:limit]], None


def collect_errors(
    cfg: Config,
    state: Dict[str, object],
    log_paths: List[Path],
    use_system_log: bool = True,
    scan_all: bool = False,
) -> Tuple[List[Dict[str, str]], Dict[str, object], List[str]]:
    """汇总日志报错与系统事件，返回 (findings, 新状态, 说明)。"""
    findings, new_state = scan_log_files(log_paths, cfg, state, scan_all=scan_all)
    notes: List[str] = []
    if use_system_log:
        events, note = windows_event_errors(cfg.event_log_hours, cfg.max_events)
        if not events:
            journal, journal_note = linux_journal_errors(cfg.event_log_hours, cfg.max_events)
            events.extend(journal)
            if journal_note and not note:
                note = journal_note
        findings.extend(events)
        if note:
            notes.append(note)
    return findings, new_state, notes
