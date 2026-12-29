"""Standalone CLI health checks. No host command is executed."""

import json
import subprocess
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli
from bastion.runner import RunResult


def response(text="", code=0, stderr=""):
    return RunResult("mock", code, text, stderr)


@pytest.fixture
def probes():
    replies = {
        "hostname": response("testhost"),
        "nproc": response("4"),
        "cat": response("0.1 0.2 0.3 1/99 1"),
        "uptime": response("up 1 hour"),
        "df": response("header\n100 20 80 20% 100 2 98 2% /"),
        "free": response("Mem: 1000 100 900\nSwap: 0 0 0"),
        "systemctl": response("active"),
        "pg_isready": response("accepting connections"),
        "ufw": response("Status: active"),
        "grep": response("", 1),
        "journalctl": response("session started"),
        "fail2ban-client": response("Jail list:"),
        "/usr/lib/update-notifier/apt-check": response(stderr="0;0"),
    }

    def fake(args, **kwargs):
        assert not kwargs.get("use_sudo")
        assert args[0] not in ("sudo", "bash")
        value = replies.get(tuple(args), replies[args[0]])
        if isinstance(value, Exception):
            raise value
        return value

    with (
        patch("bastion.commands.health.run", side_effect=fake),
        patch("bastion.commands.health.read_metrics", return_value={}),
        patch("bastion.commands.health.read_sample", return_value={}),
    ):
        yield replies


def status(*args, code=0, options=()):
    result = CliRunner().invoke(cli, ["--json", *options, "health", "status", *args])
    assert result.exit_code == code, (result.output, result.exception)
    doc = json.loads(result.stdout)
    assert doc["ok"] is True
    assert "system" in doc["data"]
    return doc["data"]


def test_healthy(probes):
    data = status("--monitor")
    assert data["health"]["overall"] == "healthy"
    assert data["health"]["complete"]
    assert data["system"]["failed_ssh_logins_24h"] == 0


def test_failed_services_keep_legacy_exit_and_support_monitoring(probes):
    probes["systemctl"] = response("failed", 3)
    assert status()["health"]["overall"] == "critical"
    report = status("--monitor", code=2)["health"]
    assert len([c for c in report["checks"] if c["status"] == "critical"]) == 6


@pytest.mark.parametrize("failure", [FileNotFoundError(), PermissionError(),
                                     subprocess.TimeoutExpired("df", 1), response("bad")])
def test_probe_failure_preserves_siblings(probes, failure):
    probes["df"] = failure
    report = status("--monitor", code=3)["health"]
    assert report["overall"] == "unknown" and not report["complete"]
    assert any(c["id"] == "service.nginx" and c["status"] == "healthy"
               for c in report["checks"])
    probes["systemctl"] = response("inactive", 3)
    assert status()["health"]["overall"] == "critical"


@pytest.mark.parametrize("used,expected,code", [(80, "warning", 1), (90, "critical", 2)])
def test_disk_thresholds(probes, used, expected, code):
    probes["df"] = response(f"header\n100 80 20 {used}% 100 2 98 2% /")
    assert status("--monitor", code=code)["health"]["overall"] == expected


def test_unreadable_security_checks_are_unknown(probes):
    probes["fail2ban-client"] = response("Jail list: sshd")
    probes[("fail2ban-client", "status", "sshd")] = PermissionError()
    probes["journalctl"] = response("", 1)
    data = status("--monitor", code=3)
    assert data["system"]["banned_ips"] == "?"
    assert data["system"]["failed_ssh_logins_24h"] == "?"
    assert not data["health"]["complete"]


def test_malformed_memory_and_missing_service_preserve_other_units(probes):
    probes["free"] = response("Mem: not-a-number")
    probes[("systemctl", "is-active", "nginx")] = FileNotFoundError()
    data = status("--monitor", code=3)
    assert any(c["id"] == "service.postgresql" and c["status"] == "healthy"
               for c in data["health"]["checks"])


def test_profile_selects_services_and_explicitly_skips_probes(probes, tmp_path):
    profile = tmp_path / "health.yaml"
    profile.write_text("health:\n  services: [worker.service]\n  skip_checks: [ssh, fail2ban, updates, ssl]")
    probes["fail2ban-client"] = AssertionError("disabled")
    report = status("--monitor", options=["--profile", str(profile)])["health"]
    assert report["complete"]
    assert [c["id"] for c in report["checks"] if c["id"].startswith("service.")] == [
        "service.worker.service"]
    assert {c["id"] for c in report["checks"] if c["status"] == "skipped"} == {
        "ssl", "ssh", "fail2ban", "updates"}


def test_deadline_stops_starting_commands(probes):
    with patch("bastion.commands.health.monotonic", side_effect=[0] + [31] * 50), \
         patch("bastion.commands.health.run") as execute:
        report = status("--monitor", code=3)["health"]
    execute.assert_not_called()
    assert all(c["reason"] == "deadline" for c in report["checks"])


def test_critical_and_incomplete_certificate_report(probes):
    probes["grep"] = response("ssl_certificate /expired/full.pem;\nssl_certificate /private/full.pem;")
    probes["openssl"] = response("notAfter=Jan 01 00:00:00 2000 GMT")
    probes[("openssl", "x509", "-enddate", "-noout", "-in", "/private/full.pem")] = PermissionError()
    report = status("--monitor", code=2)["health"]
    assert report["overall"] == "critical"
    assert not report["complete"]


def test_human_dashboard_shows_verdict(probes):
    probes["systemctl"] = response("failed", 3)
    result = CliRunner().invoke(cli, ["health", "status"])
    assert result.exit_code == 0
    assert "Overall: CRITICAL" in result.output


def test_monitoring_dry_run_never_executes():
    with patch("bastion.runner.subprocess.run") as execute:
        status("--monitor", code=3, options=["--dry-run"])
    execute.assert_not_called()


def test_disk_excludes_cloud_init_media_but_checks_data_volumes():
    def df(args, **kwargs):
        assert args[0] == "df"
        excluded = {args[i+1] for i, arg in enumerate(args) if arg == "-x"}
        assert {"iso9660", "efivarfs"} <= excluded
        return response("header\n10 3 7 30% 100 2 98 2% /\n1 1 0 100% 100 2 98 2% /data")

    with patch("bastion.commands.health.run", side_effect=df):
        result = CliRunner().invoke(cli, ["--json", "health", "disk"])
    assert result.exit_code == 0
    rows = json.loads(result.stdout)["tables"][0]["rows"]
    assert rows[1]["Mount"] == "/data" and rows[1]["Usage"] == "100.0%"


@pytest.mark.parametrize("rc, code", [(1, 2), (2, 2), (3, 3)])
def test_active_postgres_wrapper_does_not_hide_cluster_outage(probes, rc, code):
    probes["pg_isready"] = response("", rc)
    data = status("--monitor", code=code)
    checks = {c["id"]: c["status"] for c in data["health"]["checks"]}
    assert checks["service.postgresql"] == "healthy"
    assert checks["postgres.readiness"] == ("critical" if code == 2 else "unknown")


def test_ufw_oneshot_does_not_imply_active_filtering(probes):
    probes["ufw"] = response("Status: inactive")
    report = status("--monitor", code=2)["health"]
    assert any(c["id"] == "ufw.status" and c["status"] == "critical"
               for c in report["checks"])
    probes["ufw"] = response("", 1)
    assert not status("--monitor", code=3)["health"]["complete"]


def test_default_clamav_optional_only_when_absent(probes, tmp_path):
    unit = "clamav-daemon"
    probes[("systemctl", "is-active", unit)] = response("inactive", 3)
    show = ("systemctl", "show", "-p", "LoadState", "--value", unit)
    probes[show] = response("not-found")
    checks = status("--monitor")["health"]["checks"]
    assert any(c["id"] == f"service.{unit}" and c["status"] == "skipped" for c in checks)
    profile = tmp_path / "required.yaml"
    profile.write_text("health:\n  services: [clamav-daemon]\n")
    status("--monitor", code=2, options=["--profile", str(profile)])
    probes[show] = response("loaded")
    status("--monitor", code=2)


def test_protected_metrics_never_require_sudo(probes):
    for cmd in ["ufw", "fail2ban-client", "journalctl", "/usr/lib/update-notifier/apt-check"]:
        probes[cmd] = AssertionError("unexpected direct access")
    counts = {"ssh": 2, "fail2ban": 3, "ufw": "active", "age_seconds": 30}
    with patch("bastion.commands.health.read_metrics", return_value=counts), \
         patch("bastion.commands.health.read_sample", return_value={"age_seconds": 15, "counts": "4;0"}):
        data = status("--monitor")
    assert data["system"]["failed_ssh_logins_24h"] == 2
    assert data["system"]["banned_ips"] == 3
    assert data["system"]["pending_updates"] == 4
    assert sum(c.get("source") == "collector" for c in data["health"]["checks"]) == 4


@pytest.mark.parametrize("age,mode,valid", [(150, 0o640, True), (151, 0o640, False),
                                           (-1, 0o640, False), (10, 0o664, False)])
def test_reject_stale_or_writable_samples(tmp_path, age, mode, valid):
    from bastion.commands.health import read_sample

    path = tmp_path / "status.json"
    path.write_text(json.dumps({"sampled_at": 500 - age, "counts": "1;0"}))
    path.chmod(mode)
    with patch("bastion.commands.health.time", return_value=500):
        assert bool(read_sample(path, 150)) == valid


@pytest.mark.parametrize("error", [FileNotFoundError(), subprocess.TimeoutExpired("apt-check", 4)])
def test_apt_fallback(probes, error):
    probes["/usr/lib/update-notifier/apt-check"] = error
    probes["/usr/bin/python3"] = response("5;2")
    data = status("--monitor", code=1)
    assert data["system"]["security_updates"] == 2
    assert data["health"]["complete"]


def configured(tmp_path, settings, code=0):
    profile = tmp_path / "monitor.yaml"
    profile.write_text("health:\n" + "".join(f"  {line}\n" for line in settings.splitlines()))
    return status("--monitor", code=code, options=["--profile", str(profile)])


@pytest.mark.parametrize("setting", [
    "memory_percent: [90, 80]", "disk_percent: [75, 75]", "inode_percent: [80, 101]",
    "certificate_days: [7, 30]", "deadlines: 5", "deadline_seconds: true",
    "readiness_url: http://example.com", "readiness_url: http://127.0.0.1@localhost",
    "readiness_url: http://127.0.0.1:70000", "mounts: [relative]",
    "services: [db]\n  optional_services: [db]", "optional_services: [--bad]",
])
def test_bad_health_profiles_fail_before_collection(tmp_path, setting):
    profile = tmp_path / "bad.yaml"
    profile.write_text(f"health:\n  {setting}\n")
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--profile", str(profile), "--json", "health", "status"])
    assert result.exit_code == 1 and not json.loads(result.stdout)["ok"]
    execute.assert_not_called()


@pytest.mark.parametrize("reply,code", [(response("200"), 0), (response("503"), 2),
                                         (response("000", 7), 2), (FileNotFoundError(), 3)])
def test_web_readiness(probes, tmp_path, reply, code):
    probes["curl"] = reply
    report = configured(tmp_path, "services: [nginx]\nreadiness_url: http://127.0.0.1/ready", code)
    checks = {c["id"]: c for c in report["health"]["checks"]}
    assert checks["service.nginx"]["status"] == "healthy"
    web = checks["web.readiness"]
    assert web["required"] and web["duration_ms"] >= 0 and web["observed_at"]
    assert web["status"] == {0: "healthy", 2: "critical", 3: "unknown"}[code]
    assert bool(web["next_action"]) == bool(code)


def test_optional_absence_and_failure(probes, tmp_path):
    probes["systemctl"] = response("inactive", 3)
    probes[("systemctl", "show", "-p", "LoadState", "--value", "worker")] = response("not-found")
    for expected in ("skipped", "critical"):
        report = configured(tmp_path, "services: []\noptional_services: [worker]")["health"]
        unit = next(c for c in report["checks"] if c["id"] == "service.worker")
        assert unit["status"] == expected and not unit["required"]
        probes["systemctl"] = response("failed", 3)


def test_storage_available_ram_and_mount_identity(probes, tmp_path):
    probes["df"] = response("header\n10 10 0 100% 10 10 0 100% /cache\n"
                            "1000 150 850 15% 100 99 1 99% /data files")
    probes["free"] = response("Mem: 1000 970 30 0 900 930\nSwap: 0 0 0")
    data = configured(tmp_path, "excluded_mounts: [/cache]", 2)
    checks = {c["id"]: c for c in data["health"]["checks"]}
    assert checks["inodes"]["resource"] == "/data files"
    assert checks["inodes"]["status"] == "critical"
    assert checks["disk"]["available"] == 850
    assert checks["ram"]["available_bytes"] == 930
    assert checks["ram"]["status"] == "healthy"
    assert data["system"]["swap_bytes"] == 0
    assert checks["load"]["averages"] == [0.1, 0.2, 0.3]
    assert checks["load"]["cores"] == 4


def test_configured_mount_missing_and_custom_memory_threshold(probes, tmp_path):
    data = configured(tmp_path, "mounts: [/data]\nmemory_percent: [10, 15]", 2)
    checks = {c["id"]: c for c in data["health"]["checks"]}
    assert checks["disk"]["reason"] == "mount_missing"
    assert checks["ram"]["status"] == "warning"


@pytest.mark.parametrize("days,code", [(-1, 2), (7, 2), (8, 1), (30, 1), (31, 0)])
def test_tls_boundaries(probes, days, code):
    from datetime import datetime, timedelta, timezone
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    probes["grep"] = response("ssl_certificate /etc/app/full.pem;")
    probes["openssl"] = response((now + timedelta(days=days)).strftime("notAfter=%b %d %H:%M:%S %Y GMT"))
    with patch("bastion.commands.health.datetime", wraps=datetime) as clock:
        clock.now.return_value = now
        checks = status("--monitor", code=code)["health"]["checks"]
    cert = next(c for c in checks if c["id"] == "ssl.certificate")
    assert cert["resource"] == "/etc/app/full.pem" and cert["value"] == days


def test_backup_and_restore_are_independent(probes, tmp_path):
    probes["head"] = response('{"kind":"backup","completed_at":1000}')
    probes[("head", "-c", "4097", "--", "/restore.json")] = response('{"kind":"restore","completed_at":90000}')
    with patch("bastion.commands.health.time", return_value=100000):
        report = configured(tmp_path, "backup_record: /backup.json\nrestore_record: /restore.json", 2)
    checks = {c["id"]: c for c in report["health"]["checks"]}
    assert checks["backup"]["status"] == "critical"
    assert checks["restore"]["status"] == "healthy"


def test_invalid_and_partial_jail_data(probes):
    probes["fail2ban-client"] = response("Jail list: sshd, web")
    probes[("fail2ban-client", "status", "sshd")] = response("Currently banned: 2")
    probes[("fail2ban-client", "status", "web")] = response("Currently banned: 0oops")
    report = status("--monitor", code=3)
    assert report["system"]["banned_ips"] == "?"
    assert any(c["resource"] == "sshd" and c["value"] == 2 for c in report["health"]["checks"])


def test_collector_publishes_report_and_freshness(probes, tmp_path):
    directory = tmp_path / "private"
    with patch("bastion.commands.health.socket.gethostname", return_value="sample"):
        result = CliRunner().invoke(cli, ["--json", "health", "collect", "--directory", str(directory)])
    assert result.exit_code == 0, result.output
    assert json.loads((directory / "latest.json").read_text())["health"] == json.loads(
        result.stdout)["data"]["health"]
    result = CliRunner().invoke(cli, ["--json", "health", "freshness",
                                      str(directory / "success.json"), "--host", "sample"])
    assert json.loads(result.stdout)["data"]["fresh"] is True


def test_unavailable_host_and_optional_only_snapshot():
    from bastion.commands.health import Snapshot
    import click
    snapshot = Snapshot(click.Context(cli, obj={"dry_run": True}))
    assert snapshot.summary()["overall"] == "unknown"
    snapshot.record("ssl", "skipped", reason="profile")
    assert not snapshot.summary()["complete"]


@pytest.mark.parametrize("jails", [None, 3])
def test_dashboard_explains_samples_and_actions(probes, jails):
    metrics = {"age_seconds": 42, "ssh": 68, "ufw": "active", "fail2ban": 512}
    if jails:
        metrics["jail_count"] = jails
    with patch("bastion.commands.health.read_metrics", return_value=metrics), \
         patch("bastion.commands.health.read_sample", return_value={"counts": "115;6", "age_seconds": 85}):
        result = CliRunner().invoke(cli, ["--json", "health", "status", "--monitor"])
    assert result.exit_code == 1
    tables = {t["name"]: t["rows"] for t in json.loads(result.stdout)["tables"]}
    rows = {r["Check"]: r for r in tables["security_and_updates"]}
    assert rows["Firewall"]["Observation"] == "UFW filtering active"
    assert "68 failed or invalid journal lines in 24h" in rows["SSH"]["Observation"]
    assert rows["Fail2ban"]["Observation"] == "512 current bans" + (" across 3 jails" if jails else "")
    assert rows["Updates"]["Observation"] == "115 pending, including 6 security updates"
    assert rows["Updates"]["Sample"] == "85s ago"
    actions = {r["Check"]: r["Action"] for r in tables["next_steps"]}
    assert set(actions) == {"SSH", "Updates"}
    assert "unattended-upgrade -v --dry-run" in actions["Updates"]
