"""Tests for fail2ban commands."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli
from bastion.commands.fail2ban import BUNDLED_JAILS, CUSTOM_FILTER_JAILS
from bastion.runner import RunResult


class TestFail2banCommands:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "--help"])
        assert result.exit_code == 0
        assert "Manage fail2ban" in result.output

    @patch("bastion.commands.fail2ban.run")
    def test_status(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="fail2ban-client status", returncode=0,
            stdout="Status\n|- Number of jail: 1\n`- Jail list: sshd",
            stderr="",
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "status"])
        assert result.exit_code == 0

    @patch("bastion.commands.fail2ban.run")
    def test_ban_ip(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="fail2ban-client set sshd banip", returncode=0, stdout="1", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "ban", "192.168.1.100", "--jail", "sshd"])
        assert result.exit_code == 0

    @patch("bastion.commands.fail2ban.run")
    def test_list_jails(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="fail2ban-client status", returncode=0,
            stdout="Status\n|- Number of jail: 2\n`- Jail list:\tsshd, nginx-http-auth",
            stderr="",
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "list-jails"])
        assert result.exit_code == 0


class TestFail2banSetup:
    @patch("bastion.commands.fail2ban.write_file_sudo")
    @patch("bastion.commands.fail2ban.run")
    def test_setup_single_jail(self, mock_run: MagicMock, mock_write: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup", "sshd"])
        assert result.exit_code == 0
        assert "Jail deployed" in result.output
        assert "reloaded" in result.output.lower()

    @patch("bastion.commands.fail2ban.write_file_sudo")
    @patch("bastion.commands.fail2ban.run")
    def test_setup_all(self, mock_run: MagicMock, mock_write: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup", "--all"])
        assert result.exit_code == 0
        assert f"{len(BUNDLED_JAILS)} jail(s) deployed" in result.output

    @patch("bastion.commands.fail2ban.write_file_sudo")
    @patch("bastion.commands.fail2ban.run")
    def test_setup_custom_filter_jail_deploys_filter(self, mock_run: MagicMock, mock_write: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup", "nginx-script-scan"])
        assert result.exit_code == 0
        assert "Filter deployed" in result.output
        assert "Jail deployed" in result.output

    @patch("bastion.commands.fail2ban.write_file_sudo")
    @patch("bastion.commands.fail2ban.run")
    def test_setup_builtin_jail_no_filter(self, mock_run: MagicMock, mock_write: MagicMock):
        """sshd uses a built-in filter, no custom filter should be deployed."""
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup", "sshd"])
        assert result.exit_code == 0
        assert "Filter deployed" not in result.output

    def test_setup_unknown_jail(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup", "nonexistent"])
        assert result.exit_code == 1
        assert "Unknown jail" in result.output

    def test_setup_no_args(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "setup"])
        assert result.exit_code == 1
        assert "Specify jail names" in result.output


class TestFail2banRemoveJail:
    @patch("bastion.commands.fail2ban.run")
    def test_remove_with_force(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "remove-jail", "sshd", "--force"])
        assert result.exit_code == 0
        assert "Jail removed" in result.output

    @patch("bastion.commands.fail2ban.run")
    def test_remove_custom_filter_jail_removes_filter(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "remove-jail", "nginx-script-scan", "--force"])
        assert result.exit_code == 0
        assert "Filter removed" in result.output
        assert "Jail removed" in result.output

    @patch("bastion.commands.fail2ban.run")
    def test_remove_prompts_without_force(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "remove-jail", "sshd"], input="y\n")
        assert result.exit_code == 0


class TestFail2banShowConfig:
    def test_show_sshd(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "show-config", "sshd"])
        assert result.exit_code == 0
        assert "[sshd]" in result.output
        assert "maxretry" in result.output

    def test_show_script_scan_includes_filter(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "show-config", "nginx-script-scan"])
        assert result.exit_code == 0
        assert "Jail: nginx-script-scan" in result.output
        assert "Filter: nginx-script-scan" in result.output
        assert "failregex" in result.output

    def test_show_unknown(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["fail2ban", "show-config", "nope"])
        assert result.exit_code == 1
        assert "Unknown jail" in result.output


@pytest.mark.parametrize("has_log", [True, False])
def test_sshd_log_source(has_log):
    with patch("bastion.commands.fail2ban.Path.is_file", return_value=has_log):
        result = CliRunner().invoke(cli, ["fail2ban", "show-config", "sshd"])
    assert result.exit_code == 0
    assert ("/var/log/auth.log" in result.output) == has_log
    assert ("backend  = systemd" in result.output) != has_log


def test_status_denied():
    with patch("bastion.runner.subprocess.run", return_value=subprocess.CompletedProcess(
        [], 1, "", "Permission denied"
    )):
        result = CliRunner().invoke(cli, ["--json", "fail2ban", "status"])
    assert result.exit_code == 1
    assert not json.loads(result.stdout)["ok"]


def test_setup_preview():
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "--dry-run", "fail2ban", "setup", "sshd"])
    execute.assert_not_called()
    assert result.exit_code == 0
    assert all(m["level"] == "dry-run" for m in json.loads(result.stdout)["messages"])


def test_failed_daemon_starts_only_after_config_validation():
    commands = []

    def fake(args, **kwargs):
        commands.append(args)
        return RunResult("mock", 0, "failed" if args[0] == "systemctl" else "", "")

    with patch("bastion.commands.fail2ban.run", side_effect=fake), \
         patch("bastion.commands.fail2ban.write_file_sudo"):
        result = CliRunner().invoke(cli, ["fail2ban", "setup", "sshd"])
    assert result.exit_code == 0
    assert commands == [
        ["fail2ban-client", "-t"],
        ["systemctl", "is-failed", "fail2ban"],
        ["systemctl", "start", "fail2ban"],
    ]


@pytest.mark.parametrize("text", ["", "bad", "Jail list: sshd,", "Jail list: ../a",
                                 "Number of jail: 2\nJail list: one", "Jail list: one, one"])
def test_bad_list_never_means_zero(text):
    with patch("bastion.commands.fail2ban.run", return_value=RunResult("", 0, text, "")):
        result = CliRunner().invoke(cli, ["--json", "fail2ban", "list-jails"])
    report = json.loads(result.stdout)
    assert result.exit_code == 1 and not report["ok"] and not report["tables"]


@pytest.mark.parametrize("before,after,outcome,code", [
    (False, False, "already_absent", 0), (True, False, "changed", 0),
    (True, True, "indeterminate", 1), (True, None, "indeterminate", 1),
])
def test_unban_checks_membership(before, after, outcome, code):
    def members(present):
        if present is None:
            return subprocess.TimeoutExpired("status", 1)
        return RunResult("", 0, f"Currently banned: {int(present)}\nBanned IP list: "
                         + ("192.0.2.42" if present else ""), "")

    with patch("bastion.commands.fail2ban.os.geteuid", return_value=1000), \
         patch("bastion.commands.fail2ban.run", side_effect=[
             members(before), RunResult("", 0, "1", ""), members(after)]) as execute:
        result = CliRunner().invoke(cli, ["--json", "fail2ban", "unban", "192.0.2.42",
                                          "--jail", "sshd", "--non-interactive"])
    assert result.exit_code == code
    assert json.loads(result.stdout)["data"]["fail2ban"]["outcome"] == outcome
    assert execute.call_count == (3 if before else 1)
    assert all(c.args[0][:2] == ["sudo", "-n"] for c in execute.call_args_list)
