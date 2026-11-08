"""配置与状态目录管理。

配置文件是可选的 JSON，缺省时使用内置默认值。命令行参数优先级高于配置文件。
所有运行期产物（基线、增量状态、报告）默认写到 ``~/.healthguard``，
不会污染被扫描的目录，也不会被误提交进 git 仓库。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Dict, List

CONFIG_FILENAME = "healthguard.json"
DEFAULT_STATE_DIRNAME = ".healthguard"

DEFAULT_EXCLUDES: List[str] = [
    "**/.git/**",
    "**/.svn/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    "**/.venv/**",
    "**/venv/**",
    "**/.tox/**",
    "**/.pytest_cache/**",
    "**/AppData/**",
    "**/Library/Caches/**",
    "**/.cache/**",
    "**/.healthguard/**",
    "**/*.tmp",
    "**/*.temp",
    "**/*.swp",
    "**/pagefile.sys",
    "**/hiberfil.sys",
    "**/swapfile.sys",
    "**/System Volume Information/**",
    "**/$RECYCLE.BIN/**",
    "**/desktop.ini",
    "**/Thumbs.db",
]

DEFAULT_ERROR_PATTERNS: List[str] = [
    r"\b(FATAL|CRITICAL|SEVERE|PANIC)\b",
    r"\bERROR\b",
    r"\bTraceback \(most recent call last\)",
    r"\b(?:Unhandled|Uncaught)\s+\w*Exception\b",
    r"\b(?:OSError|IOError|PermissionError|FileNotFoundError|MemoryError)\b",
    r"\b(?:disk|filesystem|checksum|CRC)\s+(?:error|failure|corrupt\w*)\b",
    r"\b(?:0x[0-9A-Fa-f]{8})\b.*\b(?:fail|error|exception)\b",
]

DEFAULT_LOG_SUFFIXES: List[str] = [".log", ".txt", ".out", ".err", ".stdout", ".stderr"]

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Config:
    """运行配置。路径支持 ``~`` 展开。"""

    watch_paths: List[str] = field(default_factory=list)
    log_paths: List[str] = field(default_factory=list)
    excludes: List[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    error_patterns: List[str] = field(default_factory=lambda: list(DEFAULT_ERROR_PATTERNS))
    log_suffixes: List[str] = field(default_factory=lambda: list(DEFAULT_LOG_SUFFIXES))
    event_log_hours: int = 24
    max_events: int = 60
    max_matches: int = 200
    max_file_mb: int = 0  # 0 表示不限制；否则跳过超过该大小的文件的哈希计算
    follow_symlinks: bool = False
    check_magic: bool = True

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "Config":
        cfg = cls()
        for key, value in (raw or {}).items():
            if hasattr(cfg, key):
                setattr(cfg, key, value)
        return cfg

    def to_dict(self) -> Dict[str, Any]:
        return {
            "watch_paths": self.watch_paths,
            "log_paths": self.log_paths,
            "excludes": self.excludes,
            "error_patterns": self.error_patterns,
            "log_suffixes": self.log_suffixes,
            "event_log_hours": self.event_log_hours,
            "max_events": self.max_events,
            "max_matches": self.max_matches,
            "max_file_mb": self.max_file_mb,
            "follow_symlinks": self.follow_symlinks,
            "check_magic": self.check_magic,
        }


def load_config(path: str = "") -> Config:
    """读取显式指定的配置文件，否则在当前目录查找，再否则使用默认值。"""
    candidates: List[Path] = []
    if path:
        candidates.append(Path(path).expanduser())
    else:
        candidates.append(Path.cwd() / CONFIG_FILENAME)
        candidates.append(Path.home() / DEFAULT_STATE_DIRNAME / CONFIG_FILENAME)

    for candidate in candidates:
        if candidate.is_file():
            with candidate.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, dict):
                raise ValueError("配置文件顶层必须是 JSON 对象: %s" % candidate)
            if path:
                print("[config] 使用配置: %s" % candidate)
            return Config.from_dict(data)
    if path:
        raise FileNotFoundError("找不到配置文件: %s" % path)
    return Config()


def state_dir(explicit: str = "") -> Path:
    """返回状态目录并确保其存在。"""
    if explicit:
        target = Path(explicit).expanduser()
    else:
        env = os.environ.get("HEALTHGUARD_HOME")
        target = Path(env).expanduser() if env else Path.home() / DEFAULT_STATE_DIRNAME
    target.mkdir(parents=True, exist_ok=True)
    return target


def is_excluded(rel_path: str, patterns: List[str]) -> bool:
    """判断相对路径是否命中排除规则。

    支持 ``**/name/**``（任意层级的目录名）、``**/*.ext`` 之类的常见写法。
    """
    rel = rel_path.replace("\\", "/").lstrip("./")
    parts = [part for part in rel.split("/") if part]
    for raw in patterns or []:
        pat = raw.replace("\\", "/").strip()
        if not pat:
            continue
        if fnmatch(rel, pat):
            return True
        trimmed = pat.replace("**/", "").replace("/**", "").strip("/")
        if not trimmed:
            continue
        if fnmatch(rel, trimmed):
            return True
        for part in parts:
            if fnmatch(part, trimmed):
                return True
    return False


def expand_paths(paths: List[str]) -> List[Path]:
    return [Path(item).expanduser() for item in paths]
