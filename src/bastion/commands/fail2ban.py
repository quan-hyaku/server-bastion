"""Fail2ban management commands."""

from __future__ import annotations

import ipaddress
import os
import subprocess
from importlib import resources
from pathlib import Path

import click

from bastion.jails import JAIL, jail_names, members
from bastion.config import get_config
from bastion.output import print_data, print_error, print_success, print_table
from bastion.runner import run, write_file_sudo


def _validate_ip(ip: str) -> None:
    """Validate an IP address string."""
    try:
        if "%" in ip:
            raise ValueError
        ipaddress.ip_address(ip)
    except ValueError:
        print_error(f"Invalid IP address: {ip}")
        raise SystemExit(1)

def _validate_jail_name(name: str) -> None:
    """Jail names are used as file names and client args — keep them plain."""
    if not JAIL.fullmatch(name):
        print_error(f"Invalid jail name: {name!r}")
        raise SystemExit(1)


# All bundled jail names
BUNDLED_JAILS = ["sshd", "nginx-script-scan", "nginx-http-auth", "nginx-botsearch"]

# Jails that need a custom filter deployed (not built-in to fail2ban)
CUSTOM_FILTER_JAILS = ["nginx-script-scan", "nginx-botsearch"]


def _jail_config(name: str) -> str:
    content = (_template_dir() / "jail.d" / f"{name}.conf").read_text()
    if name == "sshd" and not Path("/var/log/auth.log").is_file():
        content = content.replace("logpath  = /var/log/auth.log\nbackend  = auto", "backend  = systemd")
    return content


def _template_dir():
    """Get path to bundled fail2ban templates."""
    return resources.files("bastion.templates.fail2ban")


def _deploy_file(src_content: str, dst: Path) -> None:
    """Write content to a system path via sudo tee."""
    write_file_sudo(dst, src_content)


@click.group("fail2ban")
def fail2ban() -> None:
    """Manage fail2ban jails and bans."""


@fail2ban.command("status")
@click.option("--jail", default=None, help="Show status for a specific jail.")
@click.pass_context
def f2b_status(ctx: click.Context, jail: str | None) -> None:
    """Show fail2ban status."""
    cfg = get_config(ctx).fail2ban
    cmd = [cfg.client_cmd, "status"]
    if jail:
        _validate_jail_name(jail)
        cmd.append(jail)
    result = run(cmd, use_sudo=True)
    if result.stdout:
        print_data("fail2ban", {"status": result.stdout})
        click.echo(result.stdout)


@fail2ban.command("ban")
@click.argument("ip")
@click.option("--jail", required=True, help="Jail to ban the IP in.")
@click.pass_context
def ban_ip(ctx: click.Context, ip: str, jail: str) -> None:
    """Ban an IP address in a jail."""
    _validate_ip(ip)
    _validate_jail_name(jail)
    cfg = get_config(ctx).fail2ban
    run([cfg.client_cmd, "set", jail, "banip", ip], use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success(f"Banned {ip} in jail '{jail}'.")


def _client(ctx: click.Context, *args: str, non_interactive: bool):
    command = [get_config(ctx).fail2ban.client_cmd, *args]
    if non_interactive and os.geteuid() != 0:
        command = ["sudo", "-n", *command]
    result = run(command, use_sudo=not non_interactive, check=False, timeout=8)
    if not result.ok:
        raise click.ClickException("Fail2ban client unavailable or permission denied.")
    return result.stdout


@fail2ban.command("unban")
@click.argument("ip")
@click.option("--jail", required=True, help="Jail to unban the IP from.")
@click.option("--non-interactive", is_flag=True, help="Never prompt for sudo.")
@click.pass_context
def unban_ip(ctx: click.Context, ip: str, jail: str, non_interactive: bool) -> None:
    """Verify membership before and after unbanning one IP."""
    _validate_ip(ip)
    _validate_jail_name(jail)
    address = ipaddress.ip_address(ip)
    target = {"jail": jail, "ip": str(address)}

    def query(*args):
        return _client(ctx, *args, non_interactive=non_interactive)

    if ctx.obj["dry_run"]:
        query("status", jail)
        query("set", jail, "unbanip", str(address))
        query("status", jail)
        return
    dispatched = False
    try:
        if address not in members(query("status", jail)):
            outcome = "already_absent"
        else:
            dispatched = True
            result = query("set", jail, "unbanip", str(address))
            if address in members(query("status", jail)) or result != "1":
                raise ValueError
            outcome = "changed"
    except (ValueError, OSError, subprocess.TimeoutExpired, click.ClickException):
        outcome = "indeterminate" if dispatched else "unavailable"
        print_data("fail2ban", {**target, "outcome": outcome})
        raise click.ClickException(f"Unban {outcome}. Check jail membership before retrying.") from None
    print_data("fail2ban", {**target, "outcome": outcome})
    if outcome == "changed":
        print_success(f"Unbanned {address} from jail '{jail}'.")
    else:
        print_success(f"{address} already absent from jail '{jail}'.")


@fail2ban.command("list-jails")
@click.option("--non-interactive", is_flag=True, help="Never prompt for sudo.")
@click.pass_context
def list_jails(ctx: click.Context, non_interactive: bool) -> None:
    """List all fail2ban jails."""
    raw = _client(ctx, "status", non_interactive=non_interactive)
    if ctx.obj["dry_run"]:
        return
    try:
        jails = jail_names(raw)
    except ValueError:
        raise click.ClickException("Invalid Fail2ban jail list.") from None
    print_data("fail2ban", {"jails": jails})
    rows = [(j,) for j in jails]
    print_table("Fail2ban Jails", ["Jail"], rows)


@fail2ban.command("setup")
@click.argument("jails", nargs=-1)
@click.option("--all", "install_all", is_flag=True, help="Install all bundled jails.")
@click.pass_context
def setup_jails(ctx: click.Context, jails: tuple[str, ...], install_all: bool) -> None:
    """Deploy fail2ban jail and filter configs.

    Install specific jails by name, or use --all for everything.

    \b
    Available jails:
      sshd              - SSH brute-force (ban after 5 attempts)
      nginx-script-scan - Block .php/.env/.git scanners
      nginx-http-auth   - Nginx basic auth brute-force
      nginx-botsearch   - Block bots probing wp-admin, phpmyadmin, etc.
    """
    cfg = get_config(ctx).fail2ban
    names = list(BUNDLED_JAILS) if install_all else list(jails)

    if not names:
        print_error("Specify jail names or use --all.")
        click.echo(f"Available: {', '.join(BUNDLED_JAILS)}")
        raise SystemExit(1)

    for name in names:
        if name not in BUNDLED_JAILS:
            print_error(f"Unknown jail: {name}")
            click.echo(f"Available: {', '.join(BUNDLED_JAILS)}")
            raise SystemExit(1)

    for name in names:
        # Deploy custom filter if needed
        if name in CUSTOM_FILTER_JAILS:
            filter_src = _template_dir() / "filter.d" / f"{name}.conf"
            filter_dst = Path(cfg.filter_dir) / f"{name}.conf"
            _deploy_file(filter_src.read_text(), filter_dst)
            if not ctx.obj.get("dry_run"):
                print_success(f"Filter deployed: {filter_dst}")

        # Deploy jail config
        jail_dst = Path(cfg.jail_dir) / f"{name}.conf"
        _deploy_file(_jail_config(name), jail_dst)
        if not ctx.obj.get("dry_run"):
            print_success(f"Jail deployed: {jail_dst}")

    # Validate before reloading. A journal-only host may have failed at boot.
    run([cfg.client_cmd, "-t"], use_sudo=True)
    if "sshd" in names and run(["systemctl", "is-failed", "fail2ban"], check=False).stdout == "failed":
        run(["systemctl", "start", "fail2ban"], use_sudo=True)
    else:
        run([cfg.client_cmd, "reload"], use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success(f"Fail2ban configuration validated and reloaded. {len(names)} jail(s) deployed.")


@fail2ban.command("remove-jail")
@click.argument("name")
@click.option("--force", is_flag=True, help="Skip confirmation.")
@click.pass_context
def remove_jail(ctx: click.Context, name: str, force: bool) -> None:
    """Remove a deployed jail config (and its custom filter if any)."""
    _validate_jail_name(name)
    cfg = get_config(ctx).fail2ban

    jail_path = Path(cfg.jail_dir) / f"{name}.conf"
    filter_path = Path(cfg.filter_dir) / f"{name}.conf"

    if not force:
        click.confirm(f"Remove jail '{name}'?", abort=True)

    if name in CUSTOM_FILTER_JAILS:
        run(["rm", "-f", str(filter_path)], use_sudo=True)
        if not ctx.obj.get("dry_run"):
            print_success(f"Filter removed: {filter_path}")

    run(["rm", "-f", str(jail_path)], use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success(f"Jail removed: {jail_path}")

    run([cfg.client_cmd, "reload"], use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success("Fail2ban reloaded.")


@fail2ban.command("show-config")
@click.argument("name")
def show_config(name: str) -> None:
    """Show the bundled config for a jail before deploying.

    \b
    Available: sshd, nginx-script-scan, nginx-http-auth, nginx-botsearch
    """
    if name not in BUNDLED_JAILS:
        print_error(f"Unknown jail: {name}")
        click.echo(f"Available: {', '.join(BUNDLED_JAILS)}")
        raise SystemExit(1)

    click.secho(f"=== Jail: {name} ===", bold=True)
    click.echo(_jail_config(name))

    if name in CUSTOM_FILTER_JAILS:
        filter_src = _template_dir() / "filter.d" / f"{name}.conf"
        click.secho(f"\n=== Filter: {name} ===", bold=True)
        click.echo(filter_src.read_text())
