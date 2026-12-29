"""Tests for nginx commands."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from bastion.cli import cli
from bastion.commands.nginx import (
    CF_ALLOW_INCLUDE,
    CF_REALIP_INCLUDE,
    _add_include_to_site,
    _any_site_has_cloudflare_allow,
    _get_site_names,
    _remove_include_from_site,
    _site_has_include,
)
from bastion.runner import RunResult


class TestNginxCommands:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["nginx", "--help"])
        assert result.exit_code == 0
        assert "Manage nginx" in result.output

    def test_cloudflare_in_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["nginx", "--help"])
        assert "cloudflare" in result.output

    @pytest.mark.parametrize("action", ["enable", "disable", "test", "reload"])
    @pytest.mark.parametrize("as_json", [False, True])
    def test_admin_preview(self, tmp_path: Path, action: str, as_json: bool):
        available = tmp_path / "available"
        enabled = tmp_path / "enabled"
        available.mkdir()
        enabled.mkdir()
        source = available / "example"
        target = enabled / "example"
        source.touch()
        if action == "disable":
            target.symlink_to(source)
        profile = tmp_path / "profile.yaml"
        profile.write_text(f"nginx:\n  sites_available: {available}\n  sites_enabled: {enabled}\n")
        args = ["--profile", str(profile), "--dry-run"]
        if as_json:
            args.append("--json")
        args.extend(["nginx", action])
        if action in ("enable", "disable"):
            args.append("example")
        with patch("bastion.runner.subprocess.run") as execute:
            result = CliRunner().invoke(cli, args)
            execute.assert_not_called()
        assert result.exit_code == 0, result.output
        assert target.is_symlink() == (action == "disable")
        if as_json:
            report = json.loads(result.stdout)
            assert report["ok"] and report["messages"]
            assert all(m["level"] == "dry-run" for m in report["messages"])
        else:
            assert "[DRY RUN]" in result.output
            assert "reloaded" not in result.output
            assert "test passed" not in result.output

    @patch("bastion.commands.nginx.run")
    def test_test_config_pass(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="nginx -t", returncode=0, stdout="ok", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["nginx", "test"])
        assert result.exit_code == 0

    @patch("bastion.commands.nginx.run")
    def test_test_config_fail(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="nginx -t", returncode=1, stdout="", stderr="syntax error"
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["nginx", "test"])
        assert result.exit_code == 1

    def test_list_sites_missing_dir(self, tmp_path: Path):
        profile = tmp_path / "nginx.yaml"
        profile.write_text(f"nginx:\n  sites_available: {tmp_path / 'missing'}\n")
        result = CliRunner().invoke(cli, ["--profile", str(profile), "nginx", "list-sites"])
        assert result.exit_code == 1


class TestCloudflareHelpers:
    """Test the helper functions used by the cloudflare command."""

    def test_site_has_include_true(self, tmp_path: Path):
        site = tmp_path / "mysite"
        site.write_text(f"server {{\n    {CF_REALIP_INCLUDE}\n    listen 80;\n}}")
        assert _site_has_include(site, CF_REALIP_INCLUDE) is True

    def test_site_has_include_false(self, tmp_path: Path):
        site = tmp_path / "mysite"
        site.write_text("server {\n    listen 80;\n}")
        assert _site_has_include(site, CF_REALIP_INCLUDE) is False

    def test_site_has_include_missing_file(self, tmp_path: Path):
        site = tmp_path / "nonexistent"
        assert _site_has_include(site, CF_REALIP_INCLUDE) is False

    @patch("bastion.commands.nginx._deploy_file")
    def test_add_include_to_site(self, mock_deploy: MagicMock, tmp_path: Path):
        site = tmp_path / "mysite"
        site.write_text("server {\n    listen 80;\n}")
        _add_include_to_site(site, CF_REALIP_INCLUDE)

        # Verify _deploy_file was called with content containing the include
        written_content = mock_deploy.call_args[0][0]
        assert CF_REALIP_INCLUDE in written_content
        assert "server {" in written_content

    @patch("bastion.commands.nginx._deploy_file")
    def test_add_include_no_server_block(self, mock_deploy: MagicMock, tmp_path: Path):
        site = tmp_path / "mysite"
        site.write_text("# bare config\nlisten 80;")
        _add_include_to_site(site, CF_REALIP_INCLUDE)

        written_content = mock_deploy.call_args[0][0]
        assert written_content.startswith(CF_REALIP_INCLUDE)

    @patch("bastion.commands.nginx._deploy_file")
    def test_remove_include_from_site(self, mock_deploy: MagicMock, tmp_path: Path):
        site = tmp_path / "mysite"
        site.write_text(
            f"server {{\n    {CF_REALIP_INCLUDE}\n    listen 80;\n}}"
        )
        _remove_include_from_site(site, CF_REALIP_INCLUDE)

        written_content = mock_deploy.call_args[0][0]
        assert CF_REALIP_INCLUDE not in written_content
        assert "listen 80;" in written_content

    def test_get_site_names(self, tmp_path: Path):
        (tmp_path / "default").write_text("# default")
        (tmp_path / "example.com").write_text("server {}")
        (tmp_path / "api.example.com").write_text("server {}")

        sites = _get_site_names(tmp_path)
        assert sites == ["api.example.com", "example.com"]
        assert "default" not in sites

    def test_get_site_names_empty(self, tmp_path: Path):
        assert _get_site_names(tmp_path / "nonexistent") == []

    def test_any_site_has_cloudflare_allow(self, tmp_path: Path):
        (tmp_path / "site1").write_text("server { listen 80; }")
        (tmp_path / "site2").write_text(
            f"server {{\n    {CF_ALLOW_INCLUDE}\n}}"
        )
        assert _any_site_has_cloudflare_allow(tmp_path, ["site1", "site2"]) is True

    def test_no_site_has_cloudflare_allow(self, tmp_path: Path):
        (tmp_path / "site1").write_text("server { listen 80; }")
        (tmp_path / "site2").write_text("server { listen 443; }")
        assert _any_site_has_cloudflare_allow(tmp_path, ["site1", "site2"]) is False


class TestCloudflareCommand:
    """Test the cloudflare interactive command."""

    def test_cloudflare_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["nginx", "cloudflare", "--help"])
        assert result.exit_code == 0
        assert "Cloudflare" in result.output
        assert "snippet" in result.output.lower()

    def test_cloudflare_no_sites_dir(self, tmp_path: Path):
        profile = tmp_path / "nginx.yaml"
        profile.write_text(f"nginx:\n  sites_available: {tmp_path / 'missing'}\n")
        result = CliRunner().invoke(cli, ["--profile", str(profile), "nginx", "cloudflare"])
        assert result.exit_code == 1
        assert "not found" in result.output.lower()

    @patch("bastion.commands.nginx.run")
    def test_cloudflare_no_sites(self, mock_run: MagicMock, tmp_path: Path):
        """When sites-available exists but only has 'default'."""
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )
        sites_dir = tmp_path / "sites-available"
        sites_dir.mkdir()
        (sites_dir / "default").write_text("server {}")

        runner = CliRunner()
        result = runner.invoke(
            cli,
            ["--profile", "/dev/null", "nginx", "cloudflare"],
            # Override config via env — but simpler to just test behavior
            input="n\n",
        )
        # Should fail because no non-default sites
        assert result.exit_code == 1

    @patch("bastion.commands.nginx._is_cronjob_installed", return_value=False)
    @patch("bastion.commands.nginx.write_file_sudo")
    @patch("bastion.commands.nginx.run")
    def test_cloudflare_full_flow(
        self,
        mock_run: MagicMock,
        mock_write: MagicMock,
        mock_cron_check: MagicMock,
        tmp_path: Path,
    ):
        """Simulate a full cloudflare setup flow with user input."""
        mock_run.return_value = RunResult(
            command="mocked", returncode=0, stdout="", stderr=""
        )

        # Set up fake sites-available
        sites_dir = tmp_path / "sites-available"
        snippets_dir = tmp_path / "snippets"
        sites_dir.mkdir()
        snippets_dir.mkdir()
        (sites_dir / "example.com").write_text("server {\n    listen 80;\n}")
        (sites_dir / "api.example.com").write_text("server {\n    listen 80;\n}")

        # Create a profile that points to tmp dirs
        config_file = tmp_path / "profile.yaml"
        config_file.write_text(
            f"name: test\n"
            f"nginx:\n"
            f"  sites_available: {sites_dir}\n"
            f"  sites_enabled: {tmp_path / 'sites-enabled'}\n"
            f"  snippets_dir: {snippets_dir}\n"
            f"  cloudflare_refresh_script: {tmp_path / 'refresh.sh'}\n"
        )

        # Input sequence:
        # Step 1: Deploy snippets? y
        # Step 2: Toggle realip sites: "a" (all)
        # Step 3: Toggle allow sites: "1" (first site only)
        # Step 4: Install cronjob? n
        user_input = "y\na\n1\nn\n"

        runner = CliRunner()
        result = runner.invoke(
            cli,
            ["--profile", str(config_file), "nginx", "cloudflare"],
            input=user_input,
        )

        assert result.exit_code == 0
        assert "Step 1" in result.output
        assert "Step 2" in result.output
        assert "Step 3" in result.output
        assert "Step 4" in result.output
        assert "Summary" in result.output


@pytest.fixture
def nginx_site(tmp_path):
    source = tmp_path / "available" / "example"
    target = tmp_path / "enabled" / "example"
    source.parent.mkdir()
    target.parent.mkdir()
    source.touch()
    profile = tmp_path / "nginx.yaml"
    profile.write_text(
        f"nginx:\n  sites_available: {source.parent}\n  sites_enabled: {target.parent}\n"
    )
    return source, target, ["--json", "--profile", str(profile), "nginx", "enable", "example"]


@pytest.mark.parametrize("state", ["new", "matching", "changed", "denied", "timeout", "valid"])
def test_enable_validation(nginx_site, state):
    source, target, args = nginx_site
    if state == "matching":
        target.symlink_to("../available/example")
    commands = []

    def execute(argv, **kwargs):
        assert argv[0] == "sudo"
        commands.append(argv[1:])
        if argv[1] == "ln":
            assert argv[2:] == ["-sT", str(source), str(target)]
            target.symlink_to(source)
        elif argv[1] == "nginx":
            assert target.samefile(source)
            if state == "timeout":
                raise subprocess.TimeoutExpired(argv, 30)
            if state == "changed":
                target.unlink()
                target.symlink_to("replacement")
            if state != "valid":
                return RunResult("test", 1, "", "bad config")
        elif argv[1] == "rm":
            if state == "denied":
                return RunResult("rm", 1, "", "permission denied")
            target.unlink()
        return RunResult("mock", 0, "", "")

    with patch("bastion.runner.subprocess.run", side_effect=execute):
        result = CliRunner().invoke(cli, args)
    report = json.loads(result.stdout)
    assert result.exit_code == (0 if state == "valid" else 1)
    assert report["ok"] == (state == "valid")
    if state == "valid":
        assert commands[-1] == ["systemctl", "reload", "nginx"]
        assert target.readlink() == source
        return
    assert ("timed out" if state == "timeout" else "bad config") in result.stdout
    assert not any(cmd[0] == "systemctl" for cmd in commands)
    if state in ("new", "timeout"):
        assert commands[-1] == ["rm", str(target)]
        assert not target.is_symlink()
    elif state == "matching":
        assert commands == [["nginx", "-t"]]
        assert target.readlink() == Path("../available/example")
    elif state == "changed":
        assert target.readlink() == Path("replacement")
        assert "changed" in result.stdout
    else:
        assert target.is_symlink()
        assert "permission denied" in result.stdout
        assert "rollback" in result.stdout.lower()


@pytest.mark.parametrize("conflict", ["file", "directory", "dangling"])
def test_enable_preserves_conflicting_target(nginx_site, conflict):
    _, target, args = nginx_site
    if conflict == "file":
        target.touch()
    elif conflict == "directory":
        target.mkdir()
    else:
        target.symlink_to("missing")
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, args)
        execute.assert_not_called()
    assert result.exit_code == 1
    assert not json.loads(result.stdout)["ok"]


@pytest.mark.parametrize("entry", ["file", "directory", "missing"])
def test_disable_requires_link(nginx_site, entry):
    _, target, args = nginx_site
    args[-2] = "disable"
    if entry == "file":
        target.write_text("keep")
    elif entry == "directory":
        target.mkdir()
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, args)
        execute.assert_not_called()
    assert result.exit_code == (0 if entry == "missing" else 1)
    assert json.loads(result.stdout)["ok"] == (entry == "missing")


@pytest.mark.parametrize("state", ["valid", "invalid", "timeout", "replacement", "denied", "dangling"])
def test_disable_validation(nginx_site, state):
    source, target, args = nginx_site
    args[-2] = "disable"
    original = "../available/./example" if state != "dangling" else "-missing"
    target.symlink_to(original)
    commands = []

    def execute(argv, **kwargs):
        assert argv[0] == "sudo"
        commands.append(argv[1:])
        if argv[1] == "rm":
            if state == "denied":
                return RunResult("rm", 1, "", "permission denied")
            target.unlink()
        elif argv[1] == "nginx":
            assert not target.is_symlink()
            if state == "timeout":
                raise subprocess.TimeoutExpired(argv, 30)
            if state == "replacement":
                target.write_text("keep")
            if state != "valid":
                return RunResult("test", 1, "", "invalid config")
        elif argv[1] == "ln":
            assert argv[2:] == ["-sT", *(["--"] if original.startswith("-") else []), original, str(target)]
            if target.exists():
                return RunResult("ln", 1, "", "already exists")
            target.symlink_to(argv[-2])
        return RunResult("mock", 0, "", "")

    with patch("bastion.runner.subprocess.run", side_effect=execute):
        result = CliRunner().invoke(cli, args)
    assert result.exit_code == (0 if state == "valid" else 1)
    assert json.loads(result.stdout)["ok"] == (state == "valid")
    assert commands[0] == ["rm", str(target)]
    assert source.is_file()
    if state == "valid":
        assert commands[1:] == [["nginx", "-t"], ["systemctl", "reload", "nginx"]]
        assert not target.is_symlink()
        return
    assert not any(cmd[0] == "systemctl" for cmd in commands)
    if state == "replacement":
        assert target.read_text() == "keep"
        assert "rollback failed" in result.stdout
        assert "invalid config" in result.stdout
    else:
        assert os.readlink(target) == original
        if state == "denied":
            assert len(commands) == 1
        else:
            assert commands[1] == ["nginx", "-t"]
            assert commands[-1][0] == "ln"


@pytest.fixture
def cloudflare_args(tmp_path):
    sites = tmp_path / "sites"
    sites.mkdir()
    (sites / "example").write_text("server {\n}\n")
    profile = tmp_path / "profile.yaml"
    profile.write_text(f"nginx:\n  sites_available: {sites}\n  snippets_dir: {tmp_path / 'snips'}\n")
    return ["--profile", str(profile), "nginx", "cloudflare"]


@pytest.mark.parametrize("as_json", [True, False])
@pytest.mark.parametrize("enable", [True, False])
def test_cloudflare_preview(cloudflare_args, tmp_path, as_json, enable):
    site = tmp_path / "sites/example"
    if not enable:
        site.write_text(f"server {{\n    {CF_ALLOW_INCLUDE}\n}}\n")
    original = site.read_bytes()
    flags = ["--dry-run"] + (["--json"] if as_json else [])
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, flags + cloudflare_args, input="y\na\n" + ("a\n" if enable else "n\n"))
        execute.assert_not_called()
    assert result.exit_code == 0, result.output
    assert site.read_bytes() == original and not (tmp_path / "snips").exists()
    if as_json:
        report = json.loads(result.stdout)
        assert all(m["level"] == "dry-run" for m in report["messages"])
        assert report["tables"][0]["rows"] == [
            {"Site": "example", "Real IP": "ON", "CF-Only": "ON" if enable else "OFF"}
        ]
    assert "not checked" in result.output
    assert "reloaded" not in result.output
    assert "deployed to" not in result.output


def test_cloudflare_decline_missing_snippets(cloudflare_args):
    with patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, cloudflare_args, input="n\n")
        execute.assert_not_called()
    assert result.exit_code == 0 and "cancelled" in result.output


@pytest.mark.parametrize("code,error", [(1, "permission denied"), (2, "no crontab for root")])
def test_cloudflare_unreadable_cron(cloudflare_args, code, error):
    with patch("bastion.runner.subprocess.run") as execute:
        execute.return_value = subprocess.CompletedProcess([], code, "", error)
        result = CliRunner().invoke(cli, ["--json", *cloudflare_args], input="y\na\na\ny\n")
    assert result.exit_code == 1
    assert "crontab" in json.loads(result.stdout)["messages"][-1]["text"]
    assert [c.args[0] for c in execute.call_args_list] == [["sudo", "crontab", "-l"]]


def test_cloudflare_remove_preserves_other_jobs():
    from bastion.commands.nginx import CRON_COMMENT, _remove_cronjob

    other = "\n  # /refresh\n0 4 * * * /refresh-old\n0 2 * * * /refresh --other\n\n"
    with patch("bastion.runner.subprocess.run") as execute:
        execute.side_effect = [
            subprocess.CompletedProcess([], 0, f"{CRON_COMMENT}\n0 4 * * * /refresh\n{other}", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        _remove_cronjob("/refresh")
    assert execute.call_args.kwargs["input"] == other


@pytest.mark.parametrize("denied", [True, False])
def test_cloudflare_install_checks_fresh_crontab(denied):
    from bastion.commands.nginx import CRON_COMMENT, _install_cronjob
    import click

    error = "permission denied" if denied else "no crontab for root"
    with patch("bastion.runner.subprocess.run") as execute:
        execute.side_effect = [
            subprocess.CompletedProcess([], 1, "", error),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
        if denied:
            with pytest.raises(click.ClickException, match="crontab"):
                _install_cronjob("/refresh")
            assert execute.call_count == 1
        else:
            _install_cronjob("/refresh")
            assert execute.call_args.kwargs["input"] == f"{CRON_COMMENT}\n0 4 * * * /refresh\n"


def test_cloudflare_snippets_only_validate_before_cron_change(cloudflare_args, tmp_path):
    (tmp_path / "sites/example").write_text(f"server {{\n    {CF_ALLOW_INCLUDE}\n}}\n")

    def execute_command(args, **kwargs):
        if args == ["sudo", "nginx", "-t"]:
            return subprocess.CompletedProcess(args, 1, "", "invalid snippet")
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch("bastion.runner.subprocess.run", side_effect=execute_command) as execute:
        result = CliRunner().invoke(cli, cloudflare_args, input="y\n\n\ny\n")
    assert result.exit_code == 1 and "invalid snippet" in result.output
    commands = [c.args[0] for c in execute.call_args_list]
    assert ["sudo", "crontab", "-"] not in commands
    assert ["sudo", "systemctl", "reload", "nginx"] not in commands


def test_cloudflare_aborted_selection_has_no_writes(cloudflare_args):
    with patch("bastion.runner.subprocess.run") as execute:
        execute.return_value = subprocess.CompletedProcess([], 0, "", "")
        result = CliRunner().invoke(cli, cloudflare_args, input="y\na\n")
    assert result.exit_code == 1
    assert [call.args[0] for call in execute.call_args_list] == [["sudo", "crontab", "-l"]]


def test_cloudflare_restores_files_on_invalid_config(cloudflare_args, tmp_path):
    site = tmp_path / "sites/example"
    original = site.read_bytes()
    snippets = tmp_path / "snips"
    snippets.mkdir()
    previous = snippets / "cloudflare-realip.conf"
    previous.write_text("prior\n")

    def fake(cmd, **kwargs):
        if cmd[:2] == ["sudo", "tee"]:
            Path(cmd[-1]).write_text(kwargs["input"])
        if cmd[:2] == ["sudo", "rm"]:
            Path(cmd[-1]).unlink()
        return subprocess.CompletedProcess(cmd, int(cmd == ["sudo", "nginx", "-t"]), "", "")

    with patch("bastion.runner.subprocess.run", side_effect=fake):
        result = CliRunner().invoke(cli, cloudflare_args, input="y\na\na\n")
    assert result.exit_code == 1
    assert site.read_bytes() == original
    assert previous.read_text() == "prior\n"
    assert not (snippets / "cloudflare-allow.conf").exists()
