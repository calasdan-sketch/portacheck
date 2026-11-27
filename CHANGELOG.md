# Changelog

## 0.1.3 - 2026-11-27

- Fix: usable Windows MAX_PATH is 259 characters (260 includes the terminating NUL). `--max-path` now defaults to 259 and a path is flagged at more than 259, not 260; the warning text and README say so.

## 0.1.2 - 2026-11-27

- Fix: name and path lengths are now counted in UTF-16 code units, the way NTFS and MAX_PATH count them. Names with emoji or other characters outside the basic plane were under-counted (an emoji counts as 2).

## 0.1.1 - 2026-11-27

- `python -m portacheck` now works.
- Odd file names (for example non-ASCII) no longer crash the report on a legacy console encoding.
