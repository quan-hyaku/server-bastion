"""Exercise the monitoring installer without access to the host package manager."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def install(tmp_path, *options):
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "dirname").symlink_to(shutil.which("dirname"))
    uv = tools / "uv"
    uv.write_text('#!/bin/sh\nprintf "%s\\n" "$UV_TOOL_BIN_DIR" "$@" > "$HOME/calls"\n')
    uv.chmod(0o700)
    return subprocess.run(
        [shutil.which("bash"), str(ROOT / "install.sh"), "--monitoring", *options],
        env={"HOME": str(tmp_path), "PATH": str(tools)}, capture_output=True, text=True,
    )


@pytest.mark.parametrize("options", [["--sudoers"], ["--repo", "unused"]])
def test_monitor_rejects_admin_options(tmp_path, options):
    result = install(tmp_path, *options)
    assert result.returncode == 1
    assert "cannot be combined" in result.stdout
    assert not (tmp_path / "calls").exists()


@pytest.mark.skipif(os.geteuid() == 0, reason="installer requires a regular account")
def test_monitor_installs_locally_without_sudo(tmp_path):
    result = install(tmp_path)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "calls").read_text().splitlines() == [
        str(tmp_path / ".local/share/bastion-monitor/bin"), "tool", "install", str(ROOT), "--force",
    ]
