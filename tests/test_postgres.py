"""Tests for postgres commands."""

from __future__ import annotations

import json
import subprocess
from unittest.mock import MagicMock, patch

from click.testing import CliRunner

from bastion.cli import cli
from bastion.runner import RunResult


class TestPostgresCommands:
    def test_help(self):
        runner = CliRunner()
        result = runner.invoke(cli, ["postgres", "--help"])
        assert result.exit_code == 0
        assert "Manage PostgreSQL" in result.output

    @patch("bastion.commands.postgres.run")
    def test_status_ok(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="pg_isready", returncode=0, stdout="accepting connections", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["postgres", "status"])
        assert result.exit_code == 0

    @patch("bastion.commands.postgres.run")
    def test_status_down(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="pg_isready", returncode=2, stdout="", stderr="refused"
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["postgres", "status"])
        assert result.exit_code == 1

    @patch("bastion.commands.postgres.run")
    def test_create_db(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="createdb", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["postgres", "create-db", "myapp"])
        assert result.exit_code == 0
        # Verify createdb was called with the db name
        call_args = mock_run.call_args[0][0]
        assert "myapp" in call_args

    @patch("bastion.commands.postgres.run")
    def test_drop_db_with_force(self, mock_run: MagicMock):
        mock_run.return_value = RunResult(
            command="dropdb", returncode=0, stdout="", stderr=""
        )
        runner = CliRunner()
        result = runner.invoke(cli, ["postgres", "drop-db", "myapp", "--force"])
        assert result.exit_code == 0


def test_local_backup_publishes_after_dump_only(tmp_path):
    profile = tmp_path / "profile.yaml"
    profile.write_text(f"postgres:\n  backup_dir: {tmp_path}\n")
    tmp = str(tmp_path / ".bastion-test")
    with patch("bastion.runner.subprocess.run", side_effect=[
        subprocess.CompletedProcess([], 0, tmp, ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "", ""),
    ]) as execute:
        result = CliRunner().invoke(cli, ["--json", "--profile", str(profile),
                                          "postgres", "backup", "demo"])
    assert result.exit_code == 0
    dest = json.loads(result.stdout)["data"]["backup"]["path"]
    assert dest.startswith(str(tmp_path / "demo-")) and dest.endswith(".sql")
    create, dump, publish = [c.args[0] for c in execute.call_args_list]
    assert create[:4] == ["sudo", "-u", "postgres", "mktemp"]
    assert dump[-3:] == ["-f", tmp, "demo"]
    assert publish[3:] == ["mv", "-T", "--", tmp, dest]


def test_failed_dump_removes_only_staging_file(tmp_path):
    profile = tmp_path / "profile.yaml"
    profile.write_text(f"postgres:\n  backup_dir: {tmp_path}\n")
    tmp = str(tmp_path / ".bastion-test")
    with patch("bastion.runner.subprocess.run", side_effect=[
        subprocess.CompletedProcess([], 0, tmp, ""),
        subprocess.CompletedProcess([], 1, "", "dump failed"),
        subprocess.CompletedProcess([], 0, "", ""),
    ]) as execute:
        result = CliRunner().invoke(cli, ["--json", "--profile", str(profile),
                                          "postgres", "backup", "demo"])
    assert result.exit_code == 1
    assert "backup" not in json.loads(result.stdout)["data"]
    assert execute.call_args.args[0] == ["sudo", "-u", "postgres", "rm", "-f", "--", tmp]


def test_missing_default_backup_directory_bootstrapped_only_for_local_postgres():
    with patch("bastion.commands.postgres.Path.lstat", side_effect=FileNotFoundError), \
         patch("bastion.runner.subprocess.run") as execute:
        result = CliRunner().invoke(cli, ["--dry-run", "--json", "postgres", "backup", "sample"])
    execute.assert_not_called()
    doc = json.loads(result.stdout)
    assert doc["ok"]
    assert doc["messages"][0]["text"] == (
        "sudo install -d -m 0700 -o postgres -g postgres /var/backups/postgresql"
    )
    assert all(message["level"] == "dry-run" for message in doc["messages"])
    assert "backup" not in doc["data"]


def test_existing_explicit_output_keeps_direct_pg_dump(tmp_path):
    dest = str(tmp_path / "custom.sql")
    with patch("bastion.commands.postgres.run") as execute:
        result = CliRunner().invoke(cli, ["--json", "postgres", "backup", "demo", "-o", dest])
    execute.assert_called_once()
    assert execute.call_args.args[0][-3:] == ["-f", dest, "demo"]
    assert json.loads(result.stdout)["data"]["backup"]["path"] == dest


def test_failed_dump_leaves_completion_record_intact(tmp_path):
    record = tmp_path / "record.json"
    record.write_text("prior")
    profile = tmp_path / "db.yaml"
    profile.write_text(f"postgres:\n  backup_dir: {tmp_path}\n")
    with patch("bastion.runner.subprocess.run", side_effect=[
        subprocess.CompletedProcess([], 0, str(tmp_path / "stage"), ""),
        subprocess.TimeoutExpired("pg_dump", 1),
        subprocess.CompletedProcess([], 0, "", ""),
    ]):
        result = CliRunner().invoke(cli, ["--profile", str(profile), "postgres", "backup",
                                          "db", "--record", str(record)])
    assert result.exit_code == 1 and record.read_text() == "prior"
