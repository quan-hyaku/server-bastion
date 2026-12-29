"""Tests for tune commands."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli
from bastion.runner import RunResult


class TestTuneCommands:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["tune", "--help"])
        assert result.exit_code == 0
        assert "System configuration" in result.output

    @patch("bastion.commands.tune.run")
    def test_sysctl_set(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="sysctl -w", returncode=0, stdout="vm.swappiness = 10", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["tune", "sysctl", "vm.swappiness", "10"])
        assert result.exit_code == 0

    @patch("bastion.commands.tune.run")
    def test_show_sysctl(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="sysctl -a", returncode=0,
            stdout="net.core.somaxconn = 128\nvm.swappiness = 60\nfs.file-max = 1000000",
            stderr="",
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["tune", "show", "--section", "sysctl"])
        assert result.exit_code == 0


@pytest.mark.parametrize("args, expected", [
    (["apply", "database", "--force"], "sudo sysctl -w vm.swappiness=1"),
    (["sysctl", "vm.swappiness", "10"], "sudo sysctl -w vm.swappiness=10"),
    (["limits", "*", "nofile", "65535"], "sudo tee -a -- /etc/security/limits.d/99-bastion.conf"),
])
def test_tune_dry_run_only_previews_commands(args, expected):
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "--dry-run", "tune", *args])
    execute.assert_not_called()
    assert result.exit_code == 0
    report = json.loads(result.stdout)
    assert report["ok"]
    assert {"level": "dry-run", "text": expected} in report["messages"]
    assert all(m["level"] != "success" for m in report["messages"])
    assert "applied" not in result.stderr


@pytest.mark.parametrize("options", [[], ["--json"]])
def test_declined_preset_does_nothing(options):
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, [*options, "tune", "apply", "database"], input="n\n")
    execute.assert_not_called()
    assert result.exit_code == 1
    if options:
        report = json.loads(result.stdout)
        assert report["ok"] is False
        assert report["messages"][-1]["level"] == "error"
    else:
        assert "Aborted" in result.output


@pytest.mark.parametrize("existing", [None, b"", b"# previous\n", b"  alice soft nofile 1024"])
def test_limits_preserves_existing_bytes(tmp_path, existing):
    target = tmp_path / "custom limits.conf"
    if existing is not None:
        target.write_bytes(existing)
    profile = tmp_path / "profile.yaml"
    profile.write_text(f"tune:\n  limits_conf: {target}\n")
    local_run = subprocess.run

    def unprivileged_tee(args, **kwargs):
        # Only run tee against the temporary file, never sudo or a host config.
        assert args == ["sudo", "tee", "-a", "--", str(target)]
        return local_run(args[1:], **kwargs)

    with patch("bastion.runner.subprocess.run", side_effect=unprivileged_tee) as execute:
        result = CliRunner().invoke(
            cli, ["--profile", str(profile), "tune", "limits", "*", "nofile", "65535"]
        )
    assert result.exit_code == 0, result.exception
    execute.assert_called_once()
    assert target.read_bytes() == (existing or b"") + b"\n* soft nofile 65535\n* hard nofile 65535\n"


def test_limits_denied_append_never_retries_with_overwrite():
    denied = subprocess.CompletedProcess([], 1, "", "Permission denied")
    with patch("bastion.runner.subprocess.run", return_value=denied) as execute:
        result = CliRunner().invoke(cli, ["--json", "tune", "limits", "*", "nofile", "65535"])
    execute.assert_called_once()
    assert execute.call_args.args[0][:4] == ["sudo", "tee", "-a", "--"]
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert not report["ok"]
    assert "Permission denied" in report["messages"][-1]["text"]
