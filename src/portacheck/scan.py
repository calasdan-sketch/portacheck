"""Walk a tree and collect portability findings, including case collisions."""
from __future__ import annotations

import os
import subprocess
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .rules import Finding, check_component

DEFAULT_SKIP = (".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache")


def case_collisions(rel_paths: Iterable[str]) -> List[Finding]:
    """Group paths by casefold; groups with more than one original are collisions.

    Pure — fed any iterable of relative paths, so the logic is testable even on
    case-insensitive filesystems that cannot physically hold both names.
    """
    index: Dict[str, List[str]] = {}
    for rel in rel_paths:
        index.setdefault(rel.casefold(), []).append(rel)
    out: List[Finding] = []
    for files in index.values():
        originals = sorted(set(files))
        if len(originals) > 1:
            out.append(
                Finding("error", "case_collision", originals[0],
                        "paths differ only by case and cannot coexist on Windows: "
                        + ", ".join(originals))
            )
    out.sort(key=lambda f: f.path)
    return out


def git_paths(root: str) -> Optional[List[str]]:
    """Tracked paths under ``root`` from ``git ls-files``, or None if git/repo is unavailable."""
    try:
        res = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
    except OSError:
        return None
    if res.returncode != 0:
        return None
    return [p for p in res.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def _walk(root: str, skip: Sequence[str], follow_symlinks: bool) -> Tuple[List[str], List[str]]:
    files: List[str] = []
    dirs: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name, bucket in [(d, dirs) for d in dirnames] + [(f, files) for f in filenames]:
            bucket.append(os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return files, dirs


def _split_tracked(paths: Iterable[str], skip: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Files from the index plus every directory prefix they imply."""
    files: List[str] = []
    dirs = set()
    for rel in paths:
        parts = rel.split("/")
        if any(part in skip for part in parts):
            continue
        files.append(rel)
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    return files, sorted(dirs)


def scan(
    root: str,
    max_path: int = 260,
    skip: Sequence[str] = DEFAULT_SKIP,
    follow_symlinks: bool = False,
    use_git: bool = True,
) -> Tuple[str, List[Finding]]:
    """Scan ``root``; return ``(mode, findings)``.

    Mode is ``git-index`` when ``root`` is inside a git work tree (only tracked
    paths are checked, so case collisions are seen even on case-insensitive
    disks), else ``filesystem`` (an ``os.walk``).
    """
    tracked = git_paths(root) if use_git else None
    if tracked is not None:
        mode = "git-index"
        files, dirs = _split_tracked(tracked, skip)
    else:
        mode = "filesystem"
        files, dirs = _walk(root, skip, follow_symlinks)

    findings: List[Finding] = []
    for rel in dirs + files:
        findings.extend(check_component(rel.rsplit("/", 1)[-1], where=rel))

    abs_root = os.path.abspath(root)
    long_dirs = set()
    for rel in dirs:
        n = len(os.path.join(abs_root, rel))
        if n > max_path:
            long_dirs.add(rel)
            if rel.rpartition("/")[0] not in long_dirs:
                findings.append(Finding("warn", "path_length", rel,
                                        f"directory path is {n} chars (> {max_path}); "
                                        "breaks tools that don't opt into long-path support"))
    if len(abs_root) > max_path:
        findings.append(Finding("warn", "path_length", ".",
                                f"directory path is {len(abs_root)} chars (> {max_path}); "
                                "breaks tools that don't opt into long-path support"))
    for rel in files:
        n = len(os.path.join(abs_root, rel))
        parent = rel.rpartition("/")[0]
        if n > max_path and parent not in long_dirs and not (not parent and len(abs_root) > max_path):
            findings.append(Finding("warn", "path_length", rel,
                                    f"file path is {n} chars (> {max_path}); "
                                    "breaks tools that don't opt into long-path support"))

    findings.extend(case_collisions(dirs + files))
    findings.sort(key=lambda f: (f.severity != "error", f.code, f.path))
    return mode, findings


def scan_tree(
    root: str,
    max_path: int = 260,
    skip: Sequence[str] = DEFAULT_SKIP,
    follow_symlinks: bool = False,
    use_git: bool = True,
) -> List[Finding]:
    """Findings only; see :func:`scan`."""
    return scan(root, max_path, skip, follow_symlinks, use_git)[1]
