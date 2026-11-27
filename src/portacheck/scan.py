"""Walk a tree and collect portability findings, including case collisions."""

from __future__ import annotations

import os
import subprocess
import unicodedata
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .rules import Finding, check_component, utf16_len

DEFAULT_PREFIX_LEN = 40  # C:\Users\<name>\source\repos\<repo>\ for typical names
DEFAULT_SKIP = (".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache")


def case_collisions(rel_paths: Iterable[str], touching: Optional[set] = None) -> List[Finding]:
    """Group paths by NFC-normalized casefold; groups with more than one original are collisions.

    Pure — fed any iterable of relative paths, so the logic is testable even on
    case-insensitive filesystems that cannot physically hold both names.
    With ``touching``, only groups containing one of those paths are reported.
    """
    index: Dict[str, List[str]] = {}
    for rel in rel_paths:
        index.setdefault(unicodedata.normalize("NFC", rel).casefold(), []).append(rel)
    out: List[Finding] = []
    for files in index.values():
        originals = sorted(set(files))
        if len(originals) > 1 and (touching is None or touching & set(originals)):
            if len({unicodedata.normalize("NFC", o) for o in originals}) == 1:
                # NTFS stores names unnormalized; macOS filesystems do not keep both.
                why = (
                    "paths differ only by Unicode normalization (NFC/NFD) and cannot "
                    "coexist on macOS (Windows keeps both): "
                )
            else:
                why = (
                    "paths differ only by case or Unicode normalization (NFC/NFD) and "
                    "cannot coexist on Windows: "
                )
            out.append(Finding("error", "case_collision", originals[0], why + ", ".join(originals)))
    out.sort(key=lambda f: f.path)
    return out


def git_entries(root: str) -> Optional[Dict[str, str]]:
    """Tracked ``{path: mode}`` under ``root`` from ``git ls-files -s``, or None if git/repo is unavailable."""
    try:
        res = subprocess.run(["git", "-C", root, "ls-files", "-s", "-z"], capture_output=True)
    except OSError:
        return None
    if res.returncode != 0:
        return None
    out: Dict[str, str] = {}
    for rec in res.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if rec:
            meta, _, path = rec.partition("\t")  # "<mode> <sha> <stage>\t<path>"
            out[path] = meta.split(" ", 1)[0]
    return out


def git_paths(root: str) -> Optional[List[str]]:
    """Tracked paths under ``root``, or None if git/repo is unavailable."""
    entries = git_entries(root)
    return None if entries is None else list(entries)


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


def _name_and_length(
    files: List[str], dirs: List[str], max_path: int, prefix_len: int
) -> List[Finding]:
    findings: List[Finding] = []
    for rel in dirs + files:
        findings.extend(check_component(rel.rsplit("/", 1)[-1], where=rel))

    # Length as a Windows checkout would see it: an assumed checkout prefix
    # (C:\Users\<name>\source\repos\<repo>\ is ~40 chars) + separator + the
    # relative path. The scanning machine's own absolute path is irrelevant.
    long_dirs = set()
    for kind, group in (("directory", dirs), ("file", files)):
        for rel in group:
            n = prefix_len + 1 + utf16_len(rel)
            if n <= max_path:
                continue
            if kind == "directory":
                long_dirs.add(rel)
            if rel.rpartition("/")[0] in long_dirs:
                continue  # parent already reported
            findings.append(
                Finding(
                    "warn",
                    "path_length",
                    rel,
                    f"{kind} path is ~{n} chars assuming a {prefix_len}-char checkout prefix "
                    f"(--prefix-len); > {max_path} breaks tools that don't opt into long-path support "
                    f"(Windows MAX_PATH is 260 including the terminating NUL, so 259 usable chars)",
                )
            )

    return findings


def scan(
    root: str,
    max_path: int = 259,
    skip: Sequence[str] = DEFAULT_SKIP,
    follow_symlinks: bool = False,
    use_git: bool = True,
    prefix_len: int = DEFAULT_PREFIX_LEN,
) -> Tuple[str, List[Finding]]:
    """Scan ``root``; return ``(mode, findings)``.

    Mode is ``git-index`` when ``root`` is inside a git work tree (only tracked
    paths are checked, so case collisions are seen even on case-insensitive
    disks), else ``filesystem`` (an ``os.walk``).
    """
    tracked = git_entries(root) if use_git else None
    if tracked is not None:
        mode = "git-index"
        files, dirs = _split_tracked(tracked, skip)
    else:
        mode = "filesystem"
        files, dirs = _walk(root, skip, follow_symlinks)

    findings = _name_and_length(files, dirs, max_path, prefix_len)
    for rel in files:
        if tracked is not None and tracked[rel] == "120000":
            findings.append(
                Finding(
                    "warn",
                    "symlink",
                    rel,
                    "tracked symlink: checked out as a plain text file on Windows unless "
                    "core.symlinks and Developer Mode are enabled",
                )
            )
    findings.extend(case_collisions(dirs + files))
    findings.sort(key=lambda f: (f.severity != "error", f.code, f.path))
    return mode, findings


def check_files(
    paths: Iterable[str],
    root: str = ".",
    max_path: int = 259,
    prefix_len: int = DEFAULT_PREFIX_LEN,
) -> List[Finding]:
    """Check only ``paths`` (e.g. staged files from a pre-commit hook).

    Collisions are checked against every path git tracks under ``root``, so a
    new ``readme.md`` collides with a tracked ``README.md``; collisions that do
    not involve ``paths`` are left to a full scan.
    """
    rels = [p.replace(os.sep, "/") for p in paths]
    files, dirs = _split_tracked((r[2:] if r.startswith("./") else r for r in rels), ())
    findings = _name_and_length(files, dirs, max_path, prefix_len)
    all_files, all_dirs = _split_tracked(set(git_paths(root) or ()) | set(files), ())
    findings.extend(case_collisions(all_files + all_dirs, touching=set(files) | set(dirs)))
    findings.sort(key=lambda f: (f.severity != "error", f.code, f.path))
    return findings


def scan_tree(
    root: str,
    max_path: int = 259,
    skip: Sequence[str] = DEFAULT_SKIP,
    follow_symlinks: bool = False,
    use_git: bool = True,
    prefix_len: int = DEFAULT_PREFIX_LEN,
) -> List[Finding]:
    """Findings only; see :func:`scan`."""
    return scan(root, max_path, skip, follow_symlinks, use_git, prefix_len)[1]
