"""基于文件头/尾签名的内容损坏检测。

哈希基线能发现「文件被改动」，但改不出来「文件本来就是坏的」（例如下载中断、
磁盘坏道写入、把文本改名成 .png）。本模块通过 magic bytes 补上这一层。
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .config import is_excluded


@dataclass(frozen=True)
class Signature:
    label: str
    extensions: Tuple[str, ...]
    heads: Tuple[bytes, ...]
    offset: int = 0
    tail: Optional[bytes] = None
    tail_window: int = 1024
    extra_offset: int = -1
    extra: Optional[bytes] = None


SIGNATURES: Tuple[Signature, ...] = (
    Signature("PNG", (".png",), (b"\x89PNG\r\n\x1a\n",), tail=b"IEND", tail_window=64),
    Signature("JPEG", (".jpg", ".jpeg", ".jpe"), (b"\xff\xd8\xff",), tail=b"\xff\xd9", tail_window=64),
    Signature("GIF", (".gif",), (b"GIF87a", b"GIF89a"), tail=b";", tail_window=16),
    Signature("BMP", (".bmp",), (b"BM",)),
    Signature("TIFF", (".tif", ".tiff"), (b"II*\x00", b"MM\x00*")),
    Signature("PDF", (".pdf",), (b"%PDF-",), tail=b"%%EOF", tail_window=2048),
    Signature("ZIP", (".zip", ".jar", ".whl", ".apk", ".epub"),
              (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"), tail=b"PK\x05\x06", tail_window=66000),
    Signature("GZIP", (".gz", ".tgz"), (b"\x1f\x8b",)),
    Signature("7-Zip", (".7z",), (b"7z\xbc\xaf'\x1c",)),
    Signature("RAR", (".rar",), (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")),
    Signature("SQLite", (".sqlite", ".sqlite3"), (b"SQLite format 3\x00",)),
    Signature("PE 可执行文件", (".exe", ".dll", ".sys"), (b"MZ",)),
    Signature("ELF", (".elf", ".so", ".o"), (b"\x7fELF",)),
    Signature("WAV", (".wav",), (b"RIFF",), extra_offset=8, extra=b"WAVE"),
    Signature("MP4/MOV", (".mp4", ".m4a", ".mov"), (b"ftyp",), offset=4),
    Signature("OLE 文档", (".doc", ".xls", ".ppt", ".msi"), (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)),
)

EXT_MAP: Dict[str, Signature] = {
    ext: sig for sig in SIGNATURES for ext in sig.extensions
}


def _read_head(path: Path, size: int) -> bytes:
    with path.open("rb") as handle:
        return handle.read(size)


def _read_tail(path: Path, size: int) -> bytes:
    with path.open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        length = handle.tell()
        handle.seek(max(0, length - size))
        return handle.read()


def is_zero_filled(path: Path, sample: int = 4096, size_hint: Optional[int] = None) -> bool:
    """前 4 KiB 全为 0x00 —— 典型的坏道/掉电后写入失败特征。"""
    try:
        block = _read_head(path, sample)
        size = size_hint if size_hint is not None else path.stat().st_size
    except OSError:
        return False
    if not block or any(block):
        return False
    # 只把「至少 4 KiB 且开头整段全零」当作异常，避免对小二进制文件误报
    return size >= sample and len(block) == sample


def check_file(path: Path) -> Optional[str]:
    """返回问题描述；None 表示未发现异常（或该类型没有校验规则）。"""
    suffix = path.suffix.lower()
    try:
        size = path.stat().st_size
    except OSError as exc:
        return "无法读取文件属性: %s" % exc

    if size == 0:
        return "文件为 0 字节（空文件）"
    if is_zero_filled(path, size_hint=size):
        return "文件开头全部是 0x00 填充，疑似磁盘写入失败或坏道"

    sig = EXT_MAP.get(suffix)
    if sig is None:
        return None

    need = sig.offset + max(len(head) for head in sig.heads) + 16
    if sig.extra is not None:
        need = max(need, sig.extra_offset + len(sig.extra))
    try:
        head = _read_head(path, need)
    except OSError as exc:
        return "无法读取文件头: %s" % exc

    if len(head) < sig.offset + min(len(item) for item in sig.heads):
        return "文件过小/被截断，不足 %s 文件头" % sig.label

    slice_ = head[sig.offset:]
    if not any(slice_.startswith(item) for item in sig.heads):
        return "文件头不符合 %s 格式（疑似损坏、下载不完整或被改写扩展名）" % sig.label

    if sig.extra is not None and not head.startswith(sig.extra, sig.extra_offset):
        return "%s 文件缺少 %s 标识，内容可能已损坏" % (sig.label, sig.extra.decode("ascii", "replace"))

    if sig.tail is not None:
        try:
            tail = _read_tail(path, sig.tail_window)
        except OSError as exc:
            return "无法读取文件尾: %s" % exc
        if sig.tail not in tail:
            return "缺少 %s 结束标记，文件很可能被截断" % sig.label
    return None


def scan_tree(root: Path, excludes: List[str], max_issues: int = 500) -> List[Dict[str, str]]:
    """遍历目录，返回内容损坏问题列表。"""
    findings: List[Dict[str, str]] = []
    if not root.exists():
        return findings
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        rel_dir = base.relative_to(root).as_posix() if base != root else ""
        dirnames[:] = [
            name for name in dirnames
            if not is_excluded((rel_dir + "/" + name).lstrip("/"), excludes)
        ]
        for name in filenames:
            rel = (rel_dir + "/" + name).lstrip("/")
            if is_excluded(rel, excludes):
                continue
            full = base / name
            if full.is_symlink():
                continue
            problem = check_file(full)
            if problem:
                findings.append({
                    "severity": "high" if "0x00" in problem or "不符合" in problem else "medium",
                    "category": "magic",
                    "path": str(full),
                    "message": problem,
                })
            if len(findings) >= max_issues:
                return findings
    return findings
