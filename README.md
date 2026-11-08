# portacheck

**Your repo works on Windows — until a contributor checks it out on Windows.** Scan any repo for the path hazards that break Windows checkouts, and fail CI before they land:

- **Reserved device names** — `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, `COM¹`–`COM³`, `LPT¹`–`LPT³`, `CONIN$`, `CONOUT$`, in any path component, with or without an extension (`aux.py` is unusable)
- **Invalid characters** — `< > : " | ? *` and control characters in names
- **Trailing dot or space** — `report.` and `report ` get silently mangled by Windows
- **Case-insensitive collisions** — `Config.json` and `config.json` can both exist on Linux (and in git) but not in one Windows checkout
- **Tracked symlinks** (git-index mode only, warning) — Windows checks a symlink out as a plain text file unless `core.symlinks` and Developer Mode are enabled
- **Unicode normalization collisions** — `café.txt` spelled with a composed `é` (NFC) and with `e` + combining accent (NFD) look identical and are both allowed in git; macOS will not keep both in one checkout (Windows does, so the finding says macOS)
- **Over-long paths and components** — a checkout path estimated past the 260-char MAX_PATH (directory and file paths, warning; see below) or the 255-char component limit (error)

## Install

```bash
pip install portacheck
```

## Usage

```bash
portacheck .                     # scan current directory
portacheck path/to/repo --json   # machine-readable findings
portacheck . --strict            # warnings (long paths) also fail
```

Exit codes: `0` clean, `1` findings, `2` usage error. Output:

```
mode: git-index
ERROR case_collision   src/Config.json: paths differ only by case or Unicode normalization (NFC/NFD) and cannot coexist on Windows: src/Config.json, src/config.json
ERROR reserved_name    lib/aux: 'aux' collides with the Windows device name AUX
WARN  path_length      src/very/deep: directory path is ~271 chars assuming a 40-char checkout prefix (--prefix-len); > 260 breaks tools that don't opt into long-path support

2 error(s), 1 warning(s) — FAIL
```

**What gets scanned.** Inside a git repo, portacheck checks the paths git tracks (`git ls-files`), so untracked build output is ignored and case collisions are caught even on a case-insensitive Windows or macOS disk that cannot hold both names. Outside a repo, or when git is not installed, it walks the filesystem instead. `--fs` forces the walk. The first output line says which: `mode: git-index` or `mode: filesystem`.

`.git`, `node_modules`, virtualenvs and caches are skipped by default in both modes; override with repeated `--skip` flags (use `--skip` with a value you fully specify; there is no "add to defaults" mode).

## pre-commit

```yaml
- repo: https://github.com/calasdan-sketch/portacheck
  rev: <commit sha>  # no release tag exists yet
  hooks:
    - id: portacheck
```

The hook runs `portacheck --files <staged files>`: name and length rules on those paths, plus case and normalization collisions against everything git already tracks (so a new `readme.md` collides with a tracked `README.md`). Collisions between files you did not touch are left to a full scan.

**Overlap with pre-commit-hooks.** The free `check-case-conflict` and `check-illegal-windows-names` hooks from pre-commit/pre-commit-hooks already cover case conflicts and most illegal names. portacheck adds checkout path-length estimates and Unicode normalization collisions, and runs as one command in CI. If you already use those hooks, portacheck is the missing half, not a replacement.

## CI

```yaml
- run: pip install portacheck
- run: portacheck . --strict
```

On GitHub Actions (`GITHUB_ACTIONS=true`), text output also prints `::error` / `::warning` workflow commands, so findings show as annotations on the PR. They are not printed with `--json`.

Cheap enough to run on every PR: one `git ls-files` call (or one tree walk outside git).

## Notes

- Name rules are pure functions (`check_component`, `check_relpath`) — unit-testable without touching a filesystem.
- **Path length is an estimate, not a measurement.** The machine running the scan is usually not where the Windows user checks out, so portacheck does not use its own absolute path. It assumes a checkout directory of `--prefix-len` characters (default 40, about the length of `C:\Users\<name>\source\repos\<repo>\` for a typical name) and adds the relative path. If your contributors clone somewhere deeper, raise `--prefix-len`.
- Long paths are warnings by default: Windows 10+ can opt into long-path support, but plenty of tooling (old zipper libs, some antivirus hooks, cmd.exe scripts) still truncates. `--strict` makes them fail.
- Runs anywhere: Linux CI runners catch Windows hazards before a Windows user ever hits them.

## License

MIT-style: use it, ship it, no warranty.
