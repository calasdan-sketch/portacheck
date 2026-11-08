"""Git-index mode: scan what git tracks, not what the local filesystem can hold."""
import os
import subprocess

import pytest

from portacheck.cli import main
from portacheck.scan import scan

pytestmark = pytest.mark.skipif(
    subprocess.run(["git", "--version"], capture_output=True).returncode != 0, reason="git not installed")


def git(repo, *args, stdin=None):
    return subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True,
                          check=True).stdout.decode().strip()


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    return repo


def add_index(repo, path, mode="100644", content=b"x"):
    """Stage a path without it existing on disk (so A.txt and a.txt both fit, even on NTFS)."""
    sha = git(repo, "hash-object", "-w", "--stdin", stdin=content)
    git(repo, "-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo", f"{mode},{sha},{path}")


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
