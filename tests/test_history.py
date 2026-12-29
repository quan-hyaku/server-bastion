import json
import subprocess
from unittest.mock import patch

import click
import pytest
from click.testing import CliRunner

from bastion import monitor
from bastion.cli import cli


def sample(status):
    return {"overall": status, "duration_ms": 20, "checks": [
        {"id": "disk", "resource": "/", "status": status, "required": True,
         "value": 99 if status == "critical" else None, "unit": "percent"}]}


def test_restart_deduplication_and_freshness(tmp_path):
    with patch("bastion.monitor.subprocess.run") as send:
        for i, status in enumerate("healthy critical critical critical unknown healthy healthy".split()):
            with monitor.exclusive(tmp_path):
                monitor.store(tmp_path, "db", sample(status), 1000 + i)
        notices = [json.loads(call.args[0][-1]) for call in send.call_args_list]
    assert [n["event"] for n in notices] == ["opening", "recovery"]
    assert notices[0]["identity"] == ["db", "disk", "/"]
    for path in tmp_path.glob("*.json"):
        assert path.stat().st_mode & 0o777 == 0o600
    record = monitor.load(tmp_path / "success.json")
    assert monitor.fresh(record, 1905, "db")
    assert not monitor.fresh(record, 1906, "db")
    assert not monitor.fresh(record, 1006, "web")


def test_maintenance_expiry_and_unknown(tmp_path):
    monitor.publish(tmp_path / "maintenance.json", {"until": 100})
    with patch("bastion.monitor.subprocess.run") as send:
        for i in range(98, 101):
            monitor.store(tmp_path, "db", sample("critical"), i)
            assert send.call_count == int(i == 100)
        for i, value in enumerate(("healthy", "unknown", "healthy"), 101):
            monitor.store(tmp_path, "db", sample(value), i)
        assert send.call_count == 1


def test_retry_cap_and_history_limit(tmp_path):
    with patch("bastion.monitor.subprocess.run", side_effect=subprocess.TimeoutExpired("logger", 1)) as send, \
         patch("bastion.monitor.HISTORY_BYTES", 300):
        for i in range(10):
            monitor.store(tmp_path, "db", sample("critical"), i)
        assert send.call_count == 3
        assert (tmp_path / "history.json").stat().st_size <= 300
        monitor.store(tmp_path, "db", sample("unknown"), monitor.RETENTION_SECONDS + 20)
    assert len(monitor.load(tmp_path / "history.json")["samples"]) == 1


def test_lock_and_permissions(tmp_path):
    with monitor.exclusive(tmp_path):
        with pytest.raises(click.ClickException, match="running"):
            with monitor.exclusive(tmp_path):
                pytest.fail()
    tmp_path.chmod(0o755)
    with pytest.raises(click.ClickException, match="private"):
        with monitor.exclusive(tmp_path):
            pytest.fail()


def test_collect_dry_run(tmp_path):
    dest = tmp_path / "state"
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--dry-run", "health", "collect", "--directory", str(dest)])
        execute.assert_not_called()
    assert result.exit_code == 0 and not dest.exists()
