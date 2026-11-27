"""python -m portacheck must work (pip's Scripts folder is often not on PATH on Windows)."""

import os
import subprocess
import sys
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")


def test_python_dash_m_prints_help():
    env = {**os.environ, "PYTHONPATH": SRC + os.pathsep + os.environ.get("PYTHONPATH", "")}
    r = subprocess.run(
        [sys.executable, "-m", "portacheck", "--help"], capture_output=True, text=True, env=env
    )
    assert r.returncode == 0
    assert "portacheck" in r.stdout.lower()


def test_odd_unicode_path_does_not_crash_on_legacy_console(tmp_path):
    (tmp_path / "café.txt").write_text("x")
    env = {**os.environ, "PYTHONPATH": SRC, "PYTHONIOENCODING": "ascii"}
    r = subprocess.run(
        [sys.executable, "-m", "portacheck", str(tmp_path), "--fs"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert "Traceback" not in r.stderr
    assert r.returncode in (0, 1)
