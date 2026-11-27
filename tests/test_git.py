"""Git-index mode: scan what git tracks, not what the local filesystem can hold."""

import os
import subprocess

import pytest

from portacheck.cli import main
from portacheck.scan import scan

pytestmark = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0,
    reason="git not installed",
)


def git(repo, *args, stdin=None):
    return (
        subprocess.run(
            ["git", "-C", str(repo), *args], input=stdin, capture_output=True, check=True
        )
        .stdout.decode()
        .strip()
    )


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


def add_index(repo, path, mode="100644", content=b"x"):
    """Stage a path without it existing on disk (so A.txt and a.txt both fit, even on NTFS)."""
    sha = git(repo, "hash-object", "-w", "--stdin", stdin=content)
    git(
        repo,
        "-c",
        "core.protectNTFS=false",
        "update-index",
        "--add",
        "--cacheinfo",
        f"{mode},{sha},{path}",
    )


def test_git_mode_sees_case_collision_the_filesystem_cannot_hold(tmp_path, capsys):
    repo = make_repo(tmp_path)
    add_index(repo, "A.txt")
    add_index(repo, "a.txt")
    mode, findings = scan(str(repo))
    assert mode == "git-index"
    assert [f.code for f in findings] == ["case_collision"]
    assert main([str(repo)]) == 1
    assert "mode: git-index" in capsys.readouterr().out


def write_raw(path):
    """Create a file even if Windows reserves its name (an extended-length prefix skips name parsing)."""
    p = str(path.resolve())
    if os.name == "nt":
        p = "\\\\?\\" + p
    with open(p, "w") as fh:
        fh.write("x")


def test_git_mode_ignores_untracked_build_output(tmp_path):
    repo = make_repo(tmp_path)
    add_index(repo, "src/main.py")
    (repo / "build").mkdir()
    write_raw(repo / "build" / "AUX.txt")  # untracked
    mode, findings = scan(str(repo))
    assert mode == "git-index" and findings == []
    # the filesystem walk does see it
    assert [f.code for f in scan(str(repo), use_git=False)[1]] == ["reserved_name"]


def test_fs_flag_forces_walk(tmp_path, capsys):
    repo = make_repo(tmp_path)
    add_index(repo, "A.txt")
    add_index(repo, "a.txt")
    mode, findings = scan(str(repo), use_git=False)
    assert mode == "filesystem" and findings == []  # nothing on disk
    assert main([str(repo), "--fs"]) == 0
    assert "mode: filesystem" in capsys.readouterr().out


def test_non_repo_falls_back_to_filesystem(tmp_path, capsys):
    (tmp_path / "ok.txt").write_text("x")
    assert scan(str(tmp_path))[0] == "filesystem"
    main([str(tmp_path)])
    assert "mode: filesystem" in capsys.readouterr().out


def test_git_mode_checks_directory_components(tmp_path):
    repo = make_repo(tmp_path)
    add_index(repo, "Docs/a.md")
    add_index(repo, "docs/b.md")
    add_index(repo, "lib/con/x.py")
    codes = sorted(f.code for f in scan(str(repo))[1])
    assert codes == ["case_collision", "reserved_name"]


def long_rel(n):
    """A relative path of exactly n chars made of 50-char components."""
    parts, left = [], n
    while left > 51:
        parts.append("d" * 50)
        left -= 51
    parts.append("f" * left)
    rel = "/".join(parts)
    assert len(rel) == n
    return rel


def test_path_length_uses_assumed_checkout_prefix_not_scan_location(tmp_path):
    short = make_repo(tmp_path)
    deep = tmp_path / ("x" * 30) / ("y" * 30)
    deep.mkdir(parents=True)
    git(deep, "init", "-q")
    for repo in (short, deep):
        add_index(repo, long_rel(225))
        add_index(repo, "ok/" + long_rel(150))
    assert scan(str(short))[1] == scan(str(deep))[1]


def test_path_length_threshold_with_default_prefix(tmp_path):
    repo = make_repo(tmp_path)
    warn, fine = long_rel(225), "z/" + long_rel(213)
    add_index(repo, warn)
    add_index(repo, fine)
    findings = scan(str(repo))[1]
    assert [f.path for f in findings] == [warn]
    assert "~266 chars assuming a 40-char checkout prefix (--prefix-len)" in findings[0].detail
    assert scan(str(repo), prefix_len=10)[1] == []


def test_files_mode_collides_with_tracked_paths(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    add_index(repo, "README.md")
    add_index(repo, "docs/guide.md")
    monkeypatch.chdir(repo)
    assert main(["--files", "readme.md"]) == 1
    out = capsys.readouterr().out
    assert "mode: files" in out and "case_collision" in out
    assert main(["--files", "ok.txt"]) == 0
    assert main(["--files", "Docs/new.md"]) == 1  # directory case clash
    assert main(["--files", "lib/aux.py"]) == 1  # name rules still apply
    # an existing collision elsewhere in the repo does not fail an unrelated file
    add_index(repo, "A.txt")
    add_index(repo, "a.txt")
    assert main(["--files", "ok.txt"]) == 0


def test_precommit_hook_manifest_ships():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / ".pre-commit-hooks.yaml").read_text(
        encoding="utf-8"
    )
    for line in (
        "id: portacheck",
        "entry: portacheck --files",
        "language: python",
        "pass_filenames: true",
    ):
        assert line in text


def test_tracked_symlink_warns(tmp_path):
    repo = make_repo(tmp_path)
    add_index(repo, "real.txt")
    add_index(repo, "link.txt", mode="120000", content=b"real.txt")
    findings = scan(str(repo))[1]
    assert [(f.severity, f.code, f.path) for f in findings] == [("warn", "symlink", "link.txt")]
    assert "core.symlinks" in findings[0].detail


def test_github_annotations(tmp_path, monkeypatch, capsys):
    repo = make_repo(tmp_path)
    add_index(repo, "lib/aux.py")
    add_index(repo, "link", mode="120000", content=b"lib")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert main([str(repo)]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert [ln for ln in lines if ln.startswith("::error file=")] == [
        "::error file=lib/aux.py::'aux.py' collides with the Windows device name AUX"
    ]
    assert sum(ln.startswith("::warning file=link::") for ln in lines) == 1
    monkeypatch.delenv("GITHUB_ACTIONS")
    main([str(repo)])
    assert "::error" not in capsys.readouterr().out


def test_annotation_escaping():
    from portacheck.cli import annotation
    from portacheck.rules import Finding

    line = annotation(Finding("error", "x", "a:b,c%.txt", "50%\r\nnext"))
    assert line == "::error file=a%3Ab%2Cc%25.txt::50%25%0D%0Anext"
