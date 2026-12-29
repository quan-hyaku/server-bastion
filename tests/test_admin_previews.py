import json
import subprocess
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli


@pytest.mark.parametrize("command", [
    "ssl cloudflare-token --remove", "ssl cloudflare-token --set",
    "ssl cloudflare-origin example.com", "ssl certbot-dns example.com",
    "ssl cloudflare-revoke example.com --delete", "ssl certbot-renew",
    "malware scan /tmp", "malware install", "malware uninstall --lmd",
    "malware update", "malware config --quarantine", "malware schedule --scan daily",
    "postgres status", "postgres create-db app", "postgres drop-db app --force",
    "postgres remote-access --enable --cidr 10.0.0.0/24",
    "fail2ban unban 192.0.2.42 --jail sshd",
])
def test_previews_do_not_touch_secrets_or_hosts(tmp_path, command):
    token = tmp_path / "token"
    token.write_text("existing-secret")
    with patch("bastion.commands.ssl.TOKEN_FILE", token), \
         patch("bastion.commands.ssl._cf_request") as request, \
         patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "--dry-run", *command.split()])
        execute.assert_not_called()
        request.assert_not_called()
    assert token.read_text() == "existing-secret"
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert {m["level"] for m in report["messages"]} == {"dry-run"}
    assert "existing-secret" not in result.output


@pytest.mark.parametrize("cmd", ["malware uninstall --lmd", "postgres drop-db app"])
def test_cancel_before_execution(cmd):
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", *cmd.split()], input="n\n")
        execute.assert_not_called()
    assert not json.loads(result.stdout)["ok"]


def test_denied_schedule_read_never_replaces_cron():
    with patch("bastion.runner.subprocess.run", return_value=subprocess.CompletedProcess(
        [], 1, "", "permission denied"
    )) as execute:
        result = CliRunner().invoke(cli, ["--json", "malware", "schedule", "--scan", "daily"])
    assert result.exit_code == 1 and execute.call_count == 1
    assert not json.loads(result.stdout)["ok"]
