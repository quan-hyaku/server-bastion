"""Nginx management commands."""

from __future__ import annotations

import os
import re
from contextlib import contextmanager
import subprocess
from importlib import resources
from pathlib import Path

import click

from bastion.config import get_config
from bastion.output import (
    console,
    print_command,
    print_error,
    print_success,
    print_table,
    print_warning,
)
from bastion.runner import CommandError, run, write_file_sudo


# ── Cloudflare helpers ──────────────────────────────────────────────

CF_REALIP_INCLUDE = "include /etc/nginx/snippets/cloudflare-realip.conf;"
CF_ALLOW_INCLUDE = "include /etc/nginx/snippets/cloudflare-allow.conf;"
CRON_COMMENT = "# bastion: cloudflare IP refresh"
CRON_SCHEDULE = "0 4 * * *"  # daily at 4 AM


def _nginx_templates():
    """Get path to bundled nginx templates."""
    return resources.files("bastion.templates.nginx")


def _deploy_file(src_content: str, dst: Path) -> None:
    """Write content to a system path via sudo tee."""
    write_file_sudo(dst, src_content)


def _site_has_include(site_path: Path, include_line: str) -> bool:
    """Check if a site config contains a specific include directive."""
    if not site_path.exists():
        return False
    content = site_path.read_text()
    return any(line.partition("#")[0].strip() == include_line for line in content.splitlines())


def _add_include_to_site(site_path: Path, include_line: str) -> None:
    """Add an include directive inside the first server block of a site config."""
    content = site_path.read_text()
    block = re.search(r"^\s*server\s*\{", content, re.MULTILINE)
    if not block:
        print_warning(f"No 'server {{' block in {site_path.name}, adding at top.")
        new_content = f"{include_line}\n{content}"
    else:
        insert_pos = block.end()
        new_content = content[:insert_pos] + f"\n    {include_line}\n" + content[insert_pos:].removeprefix("\n")

    _deploy_file(new_content, site_path)


def _remove_include_from_site(site_path: Path, include_line: str) -> None:
    """Remove an include directive from a site config."""
    content = site_path.read_text()
    lines = content.splitlines(keepends=True)
    new_lines = [line for line in lines if line.partition("#")[0].strip() != include_line]
    _deploy_file("".join(new_lines), site_path)


def _validate_site_name(site: str) -> None:
    """A site is a bare filename in sites-available — never a path."""
    if not site or "/" in site or site in (".", ".."):
        print_error(f"Invalid site name: {site!r}")
        raise SystemExit(1)


def _get_site_names(sites_available: Path) -> list[str]:
    """Get sorted list of site config filenames."""
    if not sites_available.exists():
        return []
    return sorted(
        p.name for p in sites_available.iterdir()
        if p.is_file() and p.name != "default"
    )


def _prompt_site_selection(
    sites: list[str],
    sites_dir: Path,
    include_line: str,
    label: str,
) -> tuple[list[str], list[str]]:
    """Interactive checklist: let user enable/disable sites.

    Use number to enable (e.g. '2'), prefix with - to disable (e.g. '-1').
    'a' enables all, 'n' disables all, empty keeps everything unchanged.

    Returns (to_enable, to_disable) lists of site names.
    """
    current_status = {
        s: _site_has_include(sites_dir / s, include_line)
        for s in sites
    }

    click.echo(f"\n{label}")
    click.echo("  Use number to enable, -number to disable (e.g. '2' or '-1')")
    click.echo("  'a' = enable all, 'n' = disable all, Enter = no changes")
    click.echo()
    for i, site in enumerate(sites, 1):
        status = "[green]ON[/green]" if current_status[site] else "[dim]OFF[/dim]"
        console.print(f"  {i}) {site}  {status}")
    click.echo()

    raw = click.prompt("Sites", default="", show_default=False)
    raw = raw.strip()

    if not raw:
        return [], []

    if raw.lower() == "a":
        to_enable = [s for s in sites if not current_status[s]]
        return to_enable, []

    if raw.lower() == "n":
        to_disable = [s for s in sites if current_status[s]]
        return [], to_disable

    to_enable_set: set[str] = set()
    to_disable_set: set[str] = set()

    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue

        disable = part.startswith("-")
        num = part.lstrip("-+")

        if num.isdigit():
            idx = int(num) - 1
            if 0 <= idx < len(sites):
                site = sites[idx]
                if disable:
                    if current_status[site]:
                        to_disable_set.add(site)
                else:
                    if not current_status[site]:
                        to_enable_set.add(site)

    return list(to_enable_set), list(to_disable_set)


@contextmanager
def _cloudflare_edits(paths: list[Path]):
    """Remember original files before any privileged writes. Serialize site edits."""
    originals = {}
    for path in paths:
        if path.is_symlink():
            raise click.ClickException(f"Refusing to edit a symbolic link: {path}")
        try:
            originals[path] = path.read_bytes().decode()
        except FileNotFoundError:
            originals[path] = None
    try:
        yield
    except (CommandError, subprocess.TimeoutExpired, OSError, SystemExit, KeyboardInterrupt):
        for path, content in reversed(list(originals.items())):
            try:
                if path.is_symlink():
                    raise OSError
                current = path.read_bytes().decode() if path.exists() else None
                if current == content:
                    continue
                if content is None:
                    run(["rm", "--", str(path)], use_sudo=True)
                else:
                    _deploy_file(content, path)
                print_warning(f"Rolled back {path}.")
            except (CommandError, subprocess.TimeoutExpired, OSError, UnicodeError):
                print_error(f"Rollback failed for {path}. Restore it before reloading nginx.")
        raise


def _apply_site_selection(
    sites_dir: Path, include: str, label: str,
    enable: list[str], disable: list[str], *, preview: bool,
) -> None:
    for site in enable:
        if preview:
            print_command(f"{site}: enable {label}", dry_run=True)
        else:
            _add_include_to_site(sites_dir / site, include)
            print_success(f"  {site}: {label} include added")
    for site in disable:
        if preview:
            print_command(f"{site}: disable {label}", dry_run=True)
        else:
            _remove_include_from_site(sites_dir / site, include)
            print_warning(f"  {site}: {label} include removed")


def _root_crontab() -> list[str]:
    """Return root's crontab lines (empty when root has no crontab)."""
    result = run(["sudo", "crontab", "-l"], check=False, strip_stdout=False)
    if result.ok:
        return result.stdout.removesuffix("\n").split("\n") if result.stdout else []
    if result.returncode == 1 and result.stderr == "no crontab for root" and not result.stdout:
        return []
    raise click.ClickException("Cannot read root crontab. Check sudo and crontab permissions.")


def _crontab_without(script_path: str) -> list[str]:
    """Preserve unrelated jobs, including commands with similar paths."""
    kept: list[str] = []
    for line in _root_crontab():
        if line.strip() == f"{CRON_SCHEDULE} {script_path}":
            if kept and kept[-1].strip() == CRON_COMMENT:
                kept.pop()
        else:
            kept.append(line)
    return kept


def _write_root_crontab(lines: list[str]) -> None:
    run(["crontab", "-"], use_sudo=True, input="".join(line + "\n" for line in lines))


def _is_cronjob_installed(script_path: str) -> bool:
    return any(line.strip() == f"{CRON_SCHEDULE} {script_path}" for line in _root_crontab())


def _install_cronjob(script_path: str) -> None:
    """Add the cloudflare refresh script to root's crontab."""
    _write_root_crontab(
        [*_crontab_without(script_path), CRON_COMMENT, f"{CRON_SCHEDULE} {script_path}"]
    )


def _remove_cronjob(script_path: str) -> None:
    """Remove the cloudflare refresh script from root's crontab."""
    _write_root_crontab(_crontab_without(script_path))


def _any_site_has_cloudflare_allow(sites_dir: Path, sites: list[str]) -> bool:
    """Check if any site has the cloudflare-allow include."""
    return any(_site_has_include(sites_dir / s, CF_ALLOW_INCLUDE) for s in sites)


# ── Commands ────────────────────────────────────────────────────────

@click.group("nginx")
def nginx() -> None:
    """Manage nginx configuration."""


@nginx.command("list-sites")
@click.pass_context
def list_sites(ctx: click.Context) -> None:
    """List available and enabled nginx sites."""
    cfg = get_config(ctx).nginx
    available = Path(cfg.sites_available)
    enabled = Path(cfg.sites_enabled)

    if not available.exists():
        print_error(f"Directory not found: {available}")
        raise SystemExit(1)

    available_sites = sorted(p.name for p in available.iterdir() if p.is_file())
    enabled_names = {p.name for p in enabled.iterdir()} if enabled.exists() else set()

    rows = [
        (site, "[green]enabled[/green]" if site in enabled_names else "[dim]disabled[/dim]")
        for site in available_sites
    ]
    print_table("Nginx Sites", ["Site", "Status"], rows)


@nginx.command("enable")
@click.argument("site")
@click.pass_context
def enable_site(ctx: click.Context, site: str) -> None:
    """Enable an nginx site by creating a symlink."""
    _validate_site_name(site)
    cfg = get_config(ctx).nginx
    source = (Path(cfg.sites_available) / site).absolute()
    target = (Path(cfg.sites_enabled) / site).absolute()

    if not source.is_file():
        print_error(f"Site config not found: {source}")
        raise SystemExit(1)

    created = not (target.is_symlink() or target.exists())
    if created:
        # Never replace a competing entry or follow a directory destination.
        run(["ln", "-sT", str(source), str(target)], use_sudo=True)
    elif not (target.is_symlink() and target.exists() and target.samefile(source)):
        raise click.ClickException(f"Refusing to replace existing nginx entry {target}")

    try:
        run(cfg.config_test_cmd, use_sudo=True)
    except (Exception, KeyboardInterrupt):
        # Restore the link even if parsing a custom test command failed.
        if created and not ctx.obj.get("dry_run"):
            try:
                if target.is_symlink() and target.readlink() == source:
                    run(["rm", str(target)], use_sudo=True)
                    print_warning(f"Validation failed. Removed new site link {target}.")
                else:
                    print_warning(f"Site link changed during validation. Inspect {target}.")
            except (CommandError, subprocess.TimeoutExpired, OSError):
                print_error(f"Site rollback failed. Inspect {target} before reloading nginx.")
        raise
    run(cfg.reload_cmd, use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success(f"Site '{site}' enabled and nginx reloaded.")


@nginx.command("disable")
@click.argument("site")
@click.pass_context
def disable_site(ctx: click.Context, site: str) -> None:
    """Disable an nginx site by removing its symlink."""
    _validate_site_name(site)
    cfg = get_config(ctx).nginx
    target = (Path(cfg.sites_enabled) / site).absolute()

    try:
        # Keep the exact link text, including relative paths and dangling links.
        original = os.readlink(target)
    except FileNotFoundError:
        print_warning(f"Site '{site}' is not currently enabled.")
        return
    except OSError as exc:
        raise click.ClickException(
            f"Cannot read site symlink {target}. Refusing removal ({exc.strerror})."
        ) from exc

    run(["rm", str(target)], use_sudo=True)
    try:
        run(cfg.config_test_cmd, use_sudo=True)
    except (Exception, KeyboardInterrupt):
        if not ctx.obj.get("dry_run"):
            # Never force replacement if another administrator recreated the entry.
            restore = ["ln", "-sT"]
            if original.startswith("-"):
                restore.append("--")
            try:
                run([*restore, original, str(target)], use_sudo=True)
                print_warning(f"Validation failed. Restored site link {target}.")
            except (CommandError, subprocess.TimeoutExpired, OSError):
                print_error(
                    f"Site rollback failed. Inspect {target} before reloading nginx. "
                    f"Original link destination was {original!r}."
                )
        raise
    run(cfg.reload_cmd, use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success(f"Site '{site}' disabled and nginx reloaded.")


@nginx.command("test")
@click.pass_context
def test_config(ctx: click.Context) -> None:
    """Test nginx configuration syntax."""
    cfg = get_config(ctx).nginx
    result = run(cfg.config_test_cmd, use_sudo=True, check=False)
    if ctx.obj.get("dry_run"):
        return
    if result.ok:
        print_success("Nginx configuration test passed.")
    else:
        print_error("Nginx configuration test failed.")
        raise SystemExit(1)


@nginx.command("reload")
@click.pass_context
def reload_nginx(ctx: click.Context) -> None:
    """Reload nginx configuration."""
    cfg = get_config(ctx).nginx
    run(cfg.config_test_cmd, use_sudo=True)
    run(cfg.reload_cmd, use_sudo=True)
    if not ctx.obj.get("dry_run"):
        print_success("Nginx reloaded successfully.")


@nginx.command("cloudflare")
@click.pass_context
def cloudflare_setup(ctx: click.Context) -> None:
    """Interactive Cloudflare setup for nginx sites.

    Walks you through:

    \b
      1. Deploy Cloudflare snippet files (real IP + allow-only)
      2. Toggle real IP restoration per site
      3. Toggle Cloudflare-only access per site
      4. Install/remove the IP refresh cronjob
    """
    cfg = get_config(ctx).nginx
    sites_dir = Path(cfg.sites_available)
    snippets_dir = Path(cfg.snippets_dir)
    script_path = cfg.cloudflare_refresh_script

    if not sites_dir.exists():
        print_error(f"Sites directory not found: {sites_dir}")
        raise SystemExit(1)

    sites = _get_site_names(sites_dir)
    if not sites:
        print_error("No site configs found (excluding 'default').")
        raise SystemExit(1)

    # ── Step 1: Deploy snippet files ────────────────────────────────
    click.secho("\n── Step 1: Deploy Cloudflare snippet files ──", bold=True)
    realip_exists = (snippets_dir / "cloudflare-realip.conf").exists()
    allow_exists = (snippets_dir / "cloudflare-allow.conf").exists()

    if realip_exists and allow_exists:
        click.echo("Snippet files already deployed.")
        redeploy = click.confirm("Re-deploy with latest bundled IPs?", default=False)
    else:
        click.echo("Cloudflare snippet files not found. These provide:")
        click.echo("  - cloudflare-realip.conf  (restore real visitor IPs)")
        click.echo("  - cloudflare-allow.conf   (block non-Cloudflare traffic)")
        redeploy = click.confirm("Deploy snippet files?", default=True)

    if not redeploy and not (realip_exists and allow_exists):
        print_warning("Setup cancelled. Both snippets are required.")
        return

    preview = ctx.obj["dry_run"]
    if not isinstance(script_path, str) or not re.fullmatch(r"/[a-zA-Z0-9_./-]+", script_path):
        raise click.ClickException("Expected a plain absolute refresh script path.")
    cron_installed = None if preview else _is_cronjob_installed(script_path)
    # ── Step 2: Toggle real IP restoration per site ─────────────────
    click.secho("\n── Step 2: Cloudflare Real IP restoration ──", bold=True)
    click.echo("Restores the real visitor IP from CF-Connecting-IP header.")
    click.echo("Needed for accurate logs, rate limiting, and geo-IP.")

    to_enable, to_disable = _prompt_site_selection(
        sites, sites_dir, CF_REALIP_INCLUDE,
        "Which sites should use Cloudflare Real IP?",
    )

    # ── Step 3: Toggle Cloudflare-only access per site ──────────────
    click.secho("\n── Step 3: Cloudflare-only access (block direct traffic) ──", bold=True)
    click.echo("Only allows requests from Cloudflare IPs, denies all others.")
    click.echo("Use this to prevent bypassing Cloudflare via direct server IP.")

    allow_enable, allow_disable = _prompt_site_selection(
        sites, sites_dir, CF_ALLOW_INCLUDE,
        "Which sites should only accept Cloudflare traffic?",
    )

    paths = [sites_dir / site for site in set(to_enable + to_disable + allow_enable + allow_disable)]
    if redeploy:
        paths.extend(snippets_dir / f"cloudflare-{kind}.conf" for kind in ("realip", "allow"))
    with _cloudflare_edits([] if preview else paths):
        if redeploy:
            run(["mkdir", "-p", str(snippets_dir)], use_sudo=True)
            realip_src = _nginx_templates() / "cloudflare-realip.conf"
            allow_src = _nginx_templates() / "cloudflare-allow.conf"
            _deploy_file(realip_src.read_text(), snippets_dir / "cloudflare-realip.conf")
            _deploy_file(allow_src.read_text(), snippets_dir / "cloudflare-allow.conf")
            if not preview:
                print_success(f"Snippet files deployed to {snippets_dir}")

        _apply_site_selection(
            sites_dir, CF_REALIP_INCLUDE, "real IP", to_enable, to_disable, preview=preview,
        )

        _apply_site_selection(
            sites_dir, CF_ALLOW_INCLUDE, "Cloudflare-only", allow_enable, allow_disable, preview=preview,
        )

        # Validate and reload before offering changes to root's schedule.
        changes_made = redeploy or to_enable or to_disable or allow_enable or allow_disable
        if changes_made:
            heading = "Planned nginx commands" if preview else "Testing & reloading nginx"
            click.secho(f"\n── {heading} ──", bold=True)
            result = run(cfg.config_test_cmd, use_sudo=True, check=False)
            if not result.ok:
                print_error("Nginx config test failed. Review site and snippet edits before reloading.")
                print_error(result.stderr)
                raise SystemExit(1)

    if changes_made:
        run(cfg.reload_cmd, use_sudo=True)
        if not preview:
            print_success("Nginx configuration valid and reloaded.")

    # ── Step 4: Cronjob ─────────────────────────────────────────────
    click.secho("\n── Step 4: Cloudflare IP refresh cronjob ──", bold=True)

    if preview:
        any_allow = bool(allow_enable) or _any_site_has_cloudflare_allow(
            sites_dir, [site for site in sites if site not in allow_disable]
        )
        action = "offer daily refresh installation if absent" if any_allow else "offer removal if present"
        print_command(f"Root crontab not checked. Would {action}.", dry_run=True)
    elif _any_site_has_cloudflare_allow(sites_dir, sites):
        click.echo("At least one site restricts to Cloudflare-only IPs.")
        click.echo("A daily cronjob keeps the IP whitelist up to date.")
        if cron_installed:
            click.echo("Cronjob is already installed.")
            if click.confirm("Keep the cronjob?", default=True):
                print_success("Cronjob unchanged.")
            else:
                _remove_cronjob(script_path)
                print_warning("Cronjob removed.")
        else:
            if click.confirm("Install daily cronjob to refresh Cloudflare IPs?", default=True):
                refresh_src = _nginx_templates() / "cloudflare-refresh.sh"
                _deploy_file(refresh_src.read_text(), Path(script_path))
                run(["chmod", "+x", script_path], use_sudo=True)
                _install_cronjob(script_path)
                print_success(f"Refresh script deployed to {script_path}")
                print_success(f"Cronjob installed: {CRON_SCHEDULE} (daily at 4 AM)")
            else:
                print_warning("Cronjob not installed. Remember to refresh IPs manually.")
    else:
        click.echo("No sites are using Cloudflare-only access.")
        if cron_installed:
            click.echo("Cronjob is installed but no longer needed.")
            if click.confirm("Remove the cronjob?", default=True):
                _remove_cronjob(script_path)
                print_warning("Cronjob removed.")
        else:
            click.echo("No cronjob needed.")

    # ── Summary ─────────────────────────────────────────────────────
    click.secho("\n── Summary ──", bold=True)
    summary_rows = []
    for site in sites:
        sp = sites_dir / site
        realip_on = _site_has_include(sp, CF_REALIP_INCLUDE)
        allow_on = _site_has_include(sp, CF_ALLOW_INCLUDE)
        if preview:
            realip_on = site in to_enable or (realip_on and site not in to_disable)
            allow_on = site in allow_enable or (allow_on and site not in allow_disable)
        realip = "ON" if realip_on else "OFF"
        allow = "ON" if allow_on else "OFF"
        realip_fmt = f"[green]{realip}[/green]" if realip == "ON" else f"[dim]{realip}[/dim]"
        allow_fmt = f"[green]{allow}[/green]" if allow == "ON" else f"[dim]{allow}[/dim]"
        summary_rows.append((site, realip_fmt, allow_fmt))

    title = "Planned Cloudflare Status" if preview else "Cloudflare Status"
    print_table(title, ["Site", "Real IP", "CF-Only"], summary_rows)

    if preview:
        return
    cron_status = "installed" if _is_cronjob_installed(script_path) else "not installed"
    click.echo(f"Refresh cronjob: {cron_status}")
    click.echo()
