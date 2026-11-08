"""文件完整性基线：建立快照、比对差异、定位丢失/被改写/新增的文件。"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterator, List, Tuple

from .config import Config, is_excluded
from .hashing import UnreadableFile, fingerprint, short_hash

BASELINE_VERSION = 1


def _key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def iter_files(roots: List[Path], cfg: Config) -> Iterator[Tuple[str, Path]]:
    """产出 (相对标识, 绝对路径)，命中排除规则或符号链接的会被跳过。"""
    for root in roots:
        if root.is_file():
            rel = root.name
            if not is_excluded(rel, cfg.excludes):
                yield rel, root
            continue
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=cfg.follow_symlinks):
            base = Path(dirpath)
            try:
                rel_dir = base.relative_to(root).as_posix()
            except ValueError:
                rel_dir = ""
            if rel_dir == ".":
                rel_dir = ""
            dirnames[:] = [
                name for name in dirnames
                if not is_excluded((rel_dir + "/" + name).lstrip("/"), cfg.excludes)
            ]
            for name in filenames:
                rel = (rel_dir + "/" + name).lstrip("/")
                if is_excluded(rel, cfg.excludes):
                    continue
                full = base / name
                if full.is_symlink() and not cfg.follow_symlinks:
                    continue
                yield (root.name + "/" + rel), full


def build_baseline(roots: List[Path], cfg: Config) -> Dict[str, object]:
    files: Dict[str, object] = {}
    unreadable: List[Dict[str, str]] = []
    for rel, full in iter_files(roots, cfg):
        key = _key(full)
        try:
            record = fingerprint(full, cfg.max_file_mb)
        except (UnreadableFile, OSError) as exc:
            unreadable.append({"path": str(full), "message": str(exc)})
            continue
        record["label"] = rel
        files[key] = record
    return {
        "version": BASELINE_VERSION,
        "created_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "roots": [str(item) for item in roots],
        "files": files,
        "unreadable": unreadable,
    }


def save_baseline(baseline: Dict[str, object], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(baseline, handle, ensure_ascii=False, indent=2)


def load_baseline(path: Path) -> Dict[str, object]:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or "files" not in data:
        raise ValueError("基线文件不是有效格式: %s" % path)
    if data.get("version") != BASELINE_VERSION:
        raise ValueError("基线版本不兼容（需要 v%s）: %s" % (BASELINE_VERSION, path))
    return data


def compare_baseline(
    baseline: Dict[str, object],
    roots: List[Path],
    cfg: Config,
    max_issues: int = 500,
) -> List[Dict[str, str]]:
    """对比当前磁盘状态与基线，返回 findings。"""
    findings: List[Dict[str, str]] = []
    files = baseline.get("files", {})
    assert isinstance(files, dict)

    for key, raw in files.items():
        record = raw if isinstance(raw, dict) else {}
        label = str(record.get("label") or key)
        full = Path(str(key))
        if not full.exists():
            findings.append({
                "severity": "high", "category": "integrity", "path": label,
                "message": "文件已丢失",
                "detail": "基线大小 %s 字节" % record.get("size", "?"),
            })
        else:
            try:
                current = fingerprint(full, cfg.max_file_mb)
            except (UnreadableFile, OSError) as exc:
                findings.append({
                    "severity": "high", "category": "integrity", "path": label,
                    "message": "文件无法读取（权限/占用/磁盘错误）", "detail": str(exc),
                })
            else:
                old_size = record.get("size")
                if old_size is not None and current["size"] != old_size:
                    findings.append({
                        "severity": "high", "category": "integrity", "path": label,
                        "message": "文件大小变化（可能被截断或追加写入）",
                        "detail": "%s -> %s 字节" % (old_size, current["size"]),
                    })
                elif current["sha256"] is not None and record.get("sha256") not in (None, current["sha256"]):
                    findings.append({
                        "severity": "high", "category": "integrity", "path": label,
                        "message": "内容指纹不一致（文件被改写，或磁盘写入损坏）",
                        "detail": "SHA-256 %s -> %s" % (
                            short_hash(str(record.get("sha256"))),
                            short_hash(str(current["sha256"])),
                        ),
                    })
                elif current["size"] == 0:
                    findings.append({
                        "severity": "medium", "category": "integrity", "path": label,
                        "message": "文件为空（0 字节）", "detail": "",
                    })
        if len(findings) >= max_issues:
            return findings

    known = set(files.keys())
    for rel, full in iter_files(roots, cfg):
        key = _key(full)
        if key in known:
            continue
        findings.append({
            "severity": "low", "category": "integrity", "path": rel,
            "message": "基线之后新增的文件", "detail": "如需纳入监控请重建基线",
        })
        if len(findings) >= max_issues:
            break

    for item in baseline.get("unreadable", []) or []:
        if not isinstance(item, dict):
            continue
        findings.append({
            "severity": "medium", "category": "integrity",
            "path": str(item.get("path", "")),
            "message": "基线建立时就无法读取，未纳入监控",
            "detail": str(item.get("message", "")),
        })
    return findings
