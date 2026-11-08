"""系统层健康信息：磁盘可用空间、运行时长、环境信息。"""

from __future__ import annotations

import ctypes
import platform
import shutil
import sys
from pathlib import Path
from typing import Dict, List, Tuple


def _windows_fixed_drives() -> List[str]:
    drives: List[str] = []
    try:
        get_type = ctypes.windll.kernel32.GetDriveTypeW
        get_type.argtypes = [ctypes.c_wchar_p]
        get_type.restype = ctypes.c_uint
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            root = "%s:\\" % letter
            if get_type(root) == 3:  # DRIVE_FIXED
                drives.append(root)
    except (AttributeError, OSError):
        pass
    return drives


def uptime_seconds() -> float:
    try:
        if sys.platform == "win32":
            tick = ctypes.windll.kernel32.GetTickCount64()
            return float(tick) / 1000.0
        with open("/proc/uptime", "r", encoding="utf-8") as handle:
            return float(handle.readline().split()[0])
    except (AttributeError, OSError, ValueError, IndexError):
        return -1.0


def environment() -> Dict[str, str]:
    uptime = uptime_seconds()
    return {
        "system": platform.platform(),
        "python": platform.python_version(),
        "machine": platform.machine(),
        "uptime": ("%.1f 小时" % (uptime / 3600)) if uptime >= 0 else "未知",
    }


def disk_findings() -> Tuple[List[Dict[str, str]], List[Dict[str, object]]]:
    """返回 (告警, 各分区用量明细)。"""
    if sys.platform == "win32":
        targets = _windows_fixed_drives()
    else:
        targets = ["/"]
        home = str(Path.home())
        if home != "/" and home not in targets:
            targets.append(home)
    findings: List[Dict[str, str]] = []
    details: List[Dict[str, object]] = []
    for target in targets:
        try:
            usage = shutil.disk_usage(target)
        except OSError as exc:
            findings.append({
                "severity": "high", "category": "system", "path": target,
                "message": "磁盘/分区无法访问（可能掉盘或文件系统损坏）", "detail": str(exc),
            })
            continue
        free_pct = usage.free / usage.total * 100 if usage.total else 100.0
        details.append({
            "path": target,
            "total_gb": round(usage.total / 1024 ** 3, 1),
            "free_gb": round(usage.free / 1024 ** 3, 1),
            "free_pct": round(free_pct, 1),
        })
        if free_pct < 10:
            findings.append({
                "severity": "high", "category": "system", "path": target,
                "message": "可用空间不足 10%，容易引发写入失败和文件损坏",
                "detail": "剩余 %.1f GB / %.1f GB" % (usage.free / 1024 ** 3, usage.total / 1024 ** 3),
            })
        elif free_pct < 20:
            findings.append({
                "severity": "medium", "category": "system", "path": target,
                "message": "可用空间低于 20%",
                "detail": "剩余 %.1f GB / %.1f GB" % (usage.free / 1024 ** 3, usage.total / 1024 ** 3),
            })
    return findings, details
