"""文件指纹计算。"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict, Optional

CHUNK_SIZE = 1024 * 1024  # 1 MiB


class UnreadableFile(OSError):
    """文件无法读取：常见于权限问题、占用中、磁盘坏道。"""


def file_stat(path: Path) -> Dict[str, int]:
    stat = path.stat()
    return {"size": stat.st_size, "mtime_ns": stat.st_mtime_ns}


def sha256_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while True:
                block = handle.read(chunk_size)
                if not block:
                    break
                digest.update(block)
    except OSError as exc:
        raise UnreadableFile("无法读取 %s: %s" % (path, exc)) from exc
    return digest.hexdigest()


def fingerprint(path: Path, max_size_mb: int = 0) -> Dict[str, object]:
    """返回单个文件的指纹记录；超过体积上限时跳过哈希（只记大小/时间）。"""
    info = file_stat(path)
    record: Dict[str, object] = {
        "size": info["size"],
        "mtime_ns": info["mtime_ns"],
        "sha256": None,
        "skipped": False,
    }
    limit = max_size_mb * 1024 * 1024
    if limit and info["size"] > limit:
        record["skipped"] = True
        return record
    if info["size"] == 0:
        # 空文件无需读取，直接给出固定的 SHA-256
        record["sha256"] = hashlib.sha256(b"").hexdigest()
        return record
    record["sha256"] = sha256_file(path)
    return record


def short_hash(value: Optional[str]) -> str:
    return (value or "-")[:12]
