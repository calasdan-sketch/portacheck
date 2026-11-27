"""portacheck CLI: scan a path and report portability hazards."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .rules import Finding
from .scan import DEFAULT_PREFIX_LEN, DEFAULT_SKIP, check_files, scan


def annotation(f: Finding) -> str:
    """A GitHub Actions workflow command for one finding, escaped per the spec."""

    def esc(text: str) -> str:
        return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    prop = esc(f.path).replace(":", "%3A").replace(",", "%2C")
    level = "error" if f.severity == "error" else "warning"
    return f"::{level} file={prop}::{esc(f.detail)}"


def _safe_streams() -> None:
    """Odd file names must never crash the report on a legacy console encoding."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="portacheck",
        description="Find repo paths that break Windows checkouts before Windows does.",
        epilog="examples:\n"
        "  portacheck .             scan this repo\n"
        "  portacheck . --strict    long paths also fail (good for CI)\n"
        "  portacheck . --json      machine-readable findings\n\n"
        "exit: 0 clean, 1 findings, 2 usage error",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("path", nargs="?", default=".", help="directory to scan (default: .)")
    ap.add_argument(
        "--max-path",
        type=int,
        default=259,
        help="warn when the checkout path would exceed this many characters (default 259: Windows MAX_PATH is 260 including the terminating NUL)",
    )
    ap.add_argument(
        "--prefix-len",
        type=int,
        default=DEFAULT_PREFIX_LEN,
        help="assumed length of the Windows checkout directory, e.g. "
        r"C:\Users\<name>\source\repos\<repo>\ (default %(default)s)",
    )
    ap.add_argument(
        "--skip",
        action="append",
        help="directory name to skip (repeatable; default: " + ", ".join(DEFAULT_SKIP) + ")",
    )
    ap.add_argument(
        "--fs",
        action="store_true",
        help="walk the filesystem even inside a git repo (default: tracked files only)",
    )
    ap.add_argument(
        "--files",
        nargs="+",
        metavar="FILE",
        help="check only these repo-relative paths (pre-commit hook mode); "
        "collisions are checked against git-tracked paths under PATH",
    )
    ap.add_argument("--strict", action="store_true", help="warnings also fail the run")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"portacheck {__version__}")
    args = ap.parse_args(argv)
    _safe_streams()

    if not os.path.isdir(args.path):
        print(f"portacheck: not a directory: {args.path}", file=sys.stderr)
        return 2

    skip = tuple(args.skip) if args.skip is not None else DEFAULT_SKIP
    if args.files:
        mode = "files"
        findings = check_files(
            args.files, args.path, max_path=args.max_path, prefix_len=args.prefix_len
        )
    else:
        mode, findings = scan(
            args.path,
            max_path=args.max_path,
            skip=skip,
            use_git=not args.fs,
            prefix_len=args.prefix_len,
        )
    errors = [f for f in findings if f.severity == "error"]
    warns = [f for f in findings if f.severity == "warn"]

    if args.json:
        print(
            json.dumps(
                {
                    "path": os.path.abspath(args.path),
                    "mode": mode,
                    "errors": len(errors),
                    "warnings": len(warns),
                    "findings": [f.as_dict() for f in findings],
                },
                indent=2,
            )
        )
    else:
        print(f"mode: {mode}")
        for f in findings:
            print(f"{f.severity.upper():5} {f.code:16} {f.path}: {f.detail}")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            for f in findings:
                print(annotation(f))
        verdict = "FAIL" if errors or (args.strict and warns) else "PASS"
        print(f"\n{len(errors)} error(s), {len(warns)} warning(s) — {verdict}")

    if errors:
        return 1
    return 1 if args.strict and warns else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
