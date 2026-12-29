"""Tests for firewall commands."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli
from bastion.runner import RunResult


class TestFirewallCommands:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["firewall", "--help"])
        assert result.exit_code == 0
        assert "Manage firewall" in result.output

    @patch("bastion.commands.firewall.run")
    def test_status(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="ufw status", returncode=0,
            stdout="Status: active\nTo                         Action      From\n22/tcp                     ALLOW       Anywhere",
            stderr="",
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["firewall", "status"])
        assert result.exit_code == 0

    @patch("bastion.commands.firewall.run")
    def test_allow_port(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="ufw allow", returncode=0, stdout="Rule added", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["firewall", "allow", "443"])
        assert result.exit_code == 0
        call_args = mock_run.call_args[0][0]
        assert "443/tcp" in call_args

    @patch("bastion.commands.firewall.run")
    def test_deny_port_udp(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="ufw deny", returncode=0, stdout="Rule added", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["firewall", "deny", "53", "--proto", "udp"])
        assert result.exit_code == 0
        call_args = mock_run.call_args[0][0]
        assert "53/udp" in call_args


@pytest.mark.parametrize("action", ["status", "list-rules"])
def test_permission_denied_is_not_an_empty_firewall(action):
    denied = subprocess.CompletedProcess([], 1, "", "Permission denied")
    with patch("bastion.runner.subprocess.run", return_value=denied):
        result = CliRunner().invoke(cli, ["--json", "firewall", action])
    assert result.exit_code == 1
    doc = json.loads(result.stdout)
    assert not doc["ok"]
    assert "Permission denied" in doc["messages"][-1]["text"]


@pytest.mark.parametrize("action", ["allow", "deny"])
def test_firewall_preview_does_not_claim_success(action):
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "--dry-run", "firewall", action, "443"])
    execute.assert_not_called()
    assert result.exit_code == 0
    assert [m["level"] for m in json.loads(result.stdout)["messages"]] == ["dry-run"]
