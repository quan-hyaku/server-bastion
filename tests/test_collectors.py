"""Collector installation previews and unprivileged diagnostics."""

import json
from pathlib import Path
import runpy
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from bastion import collectors
from bastion.cli import cli
from bastion.runner import RunResult


def test_setup_dry_run_and_confirmation():
    with patch("subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "--dry-run", "health", "setup"])
        assert result.exit_code == 0
        assert not json.loads(result.stdout)["data"]["setup"]["applied"]
        assert "install-metrics.sh" in result.stdout
        assert CliRunner().invoke(cli, ["health", "setup"], input="n\n").exit_code == 1
        assert CliRunner().invoke(cli, ["--json", "health", "setup"]).exit_code == 2
        execute.assert_not_called()


def test_setup_uses_current_user_and_trusted_assets(monkeypatch):
    monkeypatch.setenv("SUDO_USER", "unrelated")
    with patch.object(collectors.os, "getuid", return_value=1001), \
         patch.object(collectors.os, "geteuid", return_value=1001), \
         patch.object(collectors.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="forge")), \
         patch.object(collectors, "run") as execute:
        result = CliRunner().invoke(cli, ["--json", "health", "setup", "--yes"])
        assert result.exit_code == 0
        execute.assert_called_once_with(
            ["/bin/bash", str(collectors.installer()), "bastion-monitor", "forge"],
            use_sudo=True, timeout=260)
        assert json.loads(result.stdout)["data"]["setup"]["applied"]


@pytest.fixture
def host(monkeypatch):
    def read(args, **kwargs):
        assert args[:2] == ["systemctl", "show"] and not kwargs.get("use_sudo")
        props = units[args[2]]
        return RunResult("show", 0, "\n".join(f"{k}={v}" for k, v in props.items()), "")

    units = {}
    for unit in ["bastion-metrics", "bastion-updates"]:
        units[unit + ".timer"] = dict(LoadState="loaded", ActiveState="active", UnitFileState="enabled")
        units[unit + ".service"] = dict(LoadState="loaded", ActiveState="inactive",
                                       Result="success", Group="bastion-monitor")
    samples = {
        collectors.METRICS_PATH: (dict(ufw="active", fail2ban=512, ssh=68, age_seconds=30), "ok"),
        collectors.UPDATES_PATH: (dict(counts="115;6", age_seconds=60), "ok"),
    }
    monkeypatch.setattr(collectors, "run", read)
    monkeypatch.setattr(collectors, "inspect_sample", lambda path, *_: samples[path])
    monkeypatch.setattr(collectors.os, "geteuid", lambda: 1001)
    monkeypatch.setattr(collectors.os, "getgroups", lambda: [1002])
    monkeypatch.setattr(collectors.grp, "getgrnam", lambda _: SimpleNamespace(gr_gid=1002))
    return units, samples


def diagnose(code):
    result = CliRunner().invoke(cli, ["--json", "health", "doctor"])
    assert result.exit_code == code, (result.exception, result.output)
    doc = json.loads(result.stdout)["data"]["doctor"]
    assert doc["ready"] == (code == 0)
    return {check["reason"] for check in doc["checks"]}


def test_idle_jobs_and_host_warnings_do_not_fail_doctor(host):
    assert diagnose(0) == {"ok"}


def test_doctor_session_and_permissions(host, monkeypatch):
    _, samples = host
    samples[collectors.METRICS_PATH] = {}, "permission_denied"
    monkeypatch.setattr(collectors.os, "getegid", lambda: 1001)
    monkeypatch.setattr(collectors.os, "getgroups", lambda: [])
    monkeypatch.setattr(collectors.os, "getgrouplist", lambda *_: [1002])
    assert diagnose(1) == {"ok", "reconnect", "permission_denied"}


def test_doctor_reports_independent_failures(host):
    units, samples = host
    units["bastion-metrics.timer"]["ActiveState"] = "inactive"
    units["bastion-updates.service"]["Result"] = "exit-code"
    samples[collectors.METRICS_PATH][0].pop("ssh")
    samples[collectors.UPDATES_PATH][0]["counts"] = "1;2"
    assert diagnose(1) == {"ok", "incomplete", "timer_inactive", "job_failed", "invalid_counts"}


def test_sample_diagnostics(tmp_path):
    path = tmp_path / "status.json"
    def reason():
        return collectors.inspect_sample(path, 150, 500)[1]
    assert reason() == "missing"
    path.write_text("{")
    path.chmod(0o640)
    assert reason() == "invalid_sample"
    path.write_text('{"sampled_at": 300}')
    assert reason() == "stale"
    path.chmod(0o666)
    assert reason() == "unsafe_file"
    link = tmp_path / "link"
    link.symlink_to(path)
    assert collectors.inspect_sample(link, 150, 500)[1] == "unsafe_file"


def test_collector_aggregates_jails_without_listing_addresses():
    script = Path(__file__).resolve().parents[1] / "packaging/collect-metrics.py"
    bans = runpy.run_path(str(script))["bans"]
    replies = iter(["Jail list: sshd, web", "Currently banned: 36", "Currently banned: 476"])
    with patch.dict(bans.__globals__, read=lambda *_: next(replies)):
        assert bans() == (512, 2)
