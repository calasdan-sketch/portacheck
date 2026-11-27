<!-- Image URLs are absolute on purpose: GitHub resolves relative paths, PyPI does not. -->
![portacheck: Catch Windows-breaking file paths before they land.](https://raw.githubusercontent.com/calasdan-sketch/portacheck/main/docs/brand/portacheck-banner.png)

**Your repo works on Windows until a contributor checks it out on Windows. portacheck scans a repo for the path names that break Windows checkouts and fails CI before they land.**

```bash
pip install portacheck && portacheck .
```

Needs Python 3.9 or newer. The last line of the output is the verdict (`PASS` or `FAIL`); the exit code is `0` when clean.

A real run (a throwaway git repo with a case collision and a very deep folder; nothing edited):

```
$ portacheck .
mode: git-index
ERROR case_collision   src/Config.json: paths differ only by case or Unicode normalization (NFC/NFD) and cannot coexist on Windows: src/Config.json, src/config.json
WARN  path_length      src/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout/checkout: directory path is ~269 chars assuming a 40-char checkout prefix (--prefix-len); > 259 breaks tools that don't opt into long-path support (Windows MAX_PATH is 260 including the terminating NUL, so 259 usable chars)

1 error(s), 1 warning(s) — FAIL
$ echo $?
1
```

- **Finds the hazards Windows will not tell you about.** Reserved device names, invalid characters, trailing dots or spaces, names that differ only by case or Unicode form, tracked symlinks, and over-long paths.
- **Works where you already run checks.** One command in CI, a `pre-commit` hook, or by hand. It reads `git ls-files`, so untracked build output is ignored. Linux runners catch Windows problems before a Windows user hits them.
- **Plain output.** One line per finding, a verdict on the last line, `--json` for tools, and GitHub Actions annotations when `GITHUB_ACTIONS=true`.

[![CI](https://github.com/calasdan-sketch/portacheck/actions/workflows/ci.yml/badge.svg)](https://github.com/calasdan-sketch/portacheck/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/portacheck)](https://pypi.org/project/portacheck/)
![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/pypi/pyversions/portacheck)

---

## What it checks

- **Reserved device names**: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, `COM¹`–`COM³`, `LPT¹`–`LPT³`, `CONIN$`, `CONOUT$`, in any path component, with or without an extension (`aux.py` is unusable)
- **Invalid characters**: `< > : " | ? *` and control characters in names
- **Trailing dot or space**: `report.` and `report ` get silently mangled by Windows
- **Case-insensitive collisions**: `Config.json` and `config.json` can both exist on Linux (and in git) but not in one Windows checkout
- **Tracked symlinks** (git-index mode only, warning): Windows checks a symlink out as a plain text file unless `core.symlinks` and Developer Mode are enabled
- **Unicode normalization collisions**: `café.txt` spelled with a composed `é` (NFC) and with `e` + combining accent (NFD) look identical and are both allowed in git; macOS will not keep both in one checkout (Windows does, so the finding says macOS)
- **Over-long paths and components**: a checkout path estimated past the 259 usable characters of MAX_PATH (260 including the terminating NUL) (directory and file paths, warning; see below) or the 255-char component limit (error)

## Quickstart

```bash
pip install portacheck
portacheck .                     # scan current directory
portacheck path/to/repo --json   # machine-readable findings
portacheck . --strict            # warnings (long paths) also fail
portacheck --help                # every option, with examples
```

Exit codes: `0` clean, `1` findings, `2` usage error.

**What gets scanned.** Inside a git repo, portacheck checks the paths git tracks (`git ls-files`), so untracked build output is ignored and case collisions are caught even on a case-insensitive Windows or macOS disk that cannot hold both names. Outside a repo, or when git is not installed, it walks the filesystem instead. `--fs` forces the walk. The first output line says which: `mode: git-index` or `mode: filesystem`.

`.git`, `node_modules`, virtualenvs and caches are skipped by default in both modes; override with repeated `--skip` flags (use `--skip` with a value you fully specify; there is no "add to defaults" mode).

### pre-commit

```yaml
- repo: https://github.com/calasdan-sketch/portacheck
  rev: <commit sha>  # no release tag exists yet
  hooks:
    - id: portacheck
```

The hook runs `portacheck --files <staged files>`: name and length rules on those paths, plus case and normalization collisions against everything git already tracks (so a new `readme.md` collides with a tracked `README.md`). Collisions between files you did not touch are left to a full scan.

**Overlap with pre-commit-hooks.** The free `check-case-conflict` and `check-illegal-windows-names` hooks from pre-commit/pre-commit-hooks already cover case conflicts and most illegal names. portacheck adds checkout path-length estimates and Unicode normalization collisions, and runs as one command in CI. If you already use those hooks, portacheck is the missing half, not a replacement.

### CI

```yaml
- run: pip install portacheck
- run: portacheck . --strict
```

On GitHub Actions (`GITHUB_ACTIONS=true`), text output also prints `::error` / `::warning` workflow commands, so findings show as annotations on the PR. They are not printed with `--json`.

Cheap enough to run on every PR: one `git ls-files` call (or one tree walk outside git).

## Limits up front

- **Path length is an estimate, not a measurement.** The machine running the scan is usually not where the Windows user checks out, so portacheck does not use its own absolute path. It assumes a checkout directory of `--prefix-len` characters (default 40, about the length of `C:\Users\<name>\source\repos\<repo>\` for a typical name) and adds the relative path. If your contributors clone somewhere deeper, raise `--prefix-len`. The limit itself is `--max-path` (default 259: MAX_PATH is 260 including the terminating NUL).
- Long paths are warnings by default: Windows 10+ can opt into long-path support, but plenty of tooling (old zipper libs, some antivirus hooks, cmd.exe scripts) still truncates. `--strict` makes them fail.
- Tracked symlinks are reported only in git-index mode.
- It finds hazards in file and folder names. It does not run your code on Windows.
- No release tag exists yet, so the pre-commit `rev` is a commit sha.

## Notes

- Name rules are pure functions (`check_component`, `check_relpath`), unit-testable without touching a filesystem.
- Runs anywhere Python runs: Linux CI runners catch Windows hazards before a Windows user ever hits them.

## Docs and links

- [Changelog](https://github.com/calasdan-sketch/portacheck/blob/main/CHANGELOG.md)
- [Report an issue](https://github.com/calasdan-sketch/portacheck/issues)
- License: MIT ([LICENSE](https://github.com/calasdan-sketch/portacheck/blob/main/LICENSE))

Made by Calas Automations (CAL-us). Need help? Call Cara 431-244-9026.
