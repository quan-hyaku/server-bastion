"""YAML config loading and typed server profiles."""

from __future__ import annotations

import re
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import click
import yaml


@dataclass
class NginxConfig:
    sites_available: str = "/etc/nginx/sites-available"
    sites_enabled: str = "/etc/nginx/sites-enabled"
    snippets_dir: str = "/etc/nginx/snippets"
    config_test_cmd: str = "nginx -t"
    reload_cmd: str = "systemctl reload nginx"
    cloudflare_refresh_script: str = "/usr/local/bin/bastion-cloudflare-refresh"


@dataclass
class PostgresConfig:
    host: str = "localhost"
    port: int = 5432
    user: str = "postgres"
    password: str = ""
    backup_dir: str = "/var/backups/postgresql"

    @property
    def is_local(self) -> bool:
        """True when the target is a local socket connection (peer auth)."""
        return self.host in ("localhost", "127.0.0.1", "::1", "")


@dataclass
class FirewallConfig:
    backend: str = "ufw"


@dataclass
class Fail2banConfig:
    client_cmd: str = "fail2ban-client"
    jail_dir: str = "/etc/fail2ban/jail.d"
    filter_dir: str = "/etc/fail2ban/filter.d"


@dataclass
class TuneConfig:
    sysctl_conf: str = "/etc/sysctl.d/99-bastion.conf"
    limits_conf: str = "/etc/security/limits.d/99-bastion.conf"


@dataclass
class HealthConfig:
    services: list[str] | None = None
    skip_checks: list[str] = field(default_factory=list)

    optional_services: list[str] = field(default_factory=list)
    mounts: list[str] = field(default_factory=list)
    excluded_mounts: list[str] = field(default_factory=list)
    disk_percent: list[int] = field(default_factory=lambda: [80, 90])
    memory_percent: list[int] = field(default_factory=lambda: [80, 90])
    inode_percent: list[int] = field(default_factory=lambda: [80, 90])
    certificate_days: list[int] = field(default_factory=lambda: [30, 7])
    deadline_seconds: int = 30
    readiness_url: str | None = None
    readiness_code: int = 200
    backup_record: str | None = None
    backup_max_hours: int = 24
    restore_record: str | None = None
    restore_max_days: int = 90

    def __post_init__(self):
        def invalid(key):
            raise click.ClickException(f"Invalid health.{key}")

        for key in ("services", "optional_services", "skip_checks", "mounts", "excluded_mounts"):
            items = getattr(self, key)
            if key == "services" and items is None:
                continue
            if not isinstance(items, list) or any(not isinstance(v, str) for v in items):
                invalid(key)
            if key.endswith("services") and any(
                not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", v) for v in items
            ):
                invalid(key)
            if key.endswith("mounts") and any(not Path(v).is_absolute() for v in items):
                invalid(key)
            setattr(self, key, list(dict.fromkeys(items)))
        if set(self.skip_checks) - {"ssl", "ssh", "fail2ban", "updates"}:
            invalid("skip_checks")
        if set(self.services or []) & set(self.optional_services):
            invalid("optional_services")
        if set(self.mounts) & set(self.excluded_mounts):
            invalid("excluded_mounts")
        for key in ("disk_percent", "memory_percent", "inode_percent", "certificate_days"):
            pair = getattr(self, key)
            if not isinstance(pair, list) or len(pair) != 2 or any(type(x) is not int for x in pair):
                invalid(key)
            warn, crit = pair
            if key == "certificate_days":
                if not 0 <= crit < warn:
                    invalid(key)
            elif not 0 <= warn < crit <= 100:
                invalid(key)
        for key, low, high in (("deadline_seconds", 1, 30), ("readiness_code", 100, 599),
                               ("backup_max_hours", 1, 87600), ("restore_max_days", 1, 3650)):
            value = getattr(self, key)
            if type(value) is not int or not low <= value <= high:
                invalid(key)
        for key in ("backup_record", "restore_record"):
            path = getattr(self, key)
            if path is not None and (not isinstance(path, str) or not Path(path).is_absolute()):
                invalid(key)
        if self.readiness_url is not None:
            try:
                if not isinstance(self.readiness_url, str) or any(
                    ord(ch) <= 32 for ch in self.readiness_url
                ):
                    invalid("readiness_url")
                url = urlsplit(self.readiness_url)
                if (url.scheme not in ("http", "https") or url.hostname not in ("127.0.0.1", "::1")
                        or url.username is not None or url.query or url.fragment or url.port == 0):
                    invalid("readiness_url")
            except ValueError:
                invalid("readiness_url")


@dataclass
class ServerProfile:
    """Top-level server profile loaded from YAML."""

    name: str = "default"
    description: str = ""
    nginx: NginxConfig = field(default_factory=NginxConfig)
    postgres: PostgresConfig = field(default_factory=PostgresConfig)
    firewall: FirewallConfig = field(default_factory=FirewallConfig)
    fail2ban: Fail2banConfig = field(default_factory=Fail2banConfig)
    health: HealthConfig = field(default_factory=HealthConfig)
    tune: TuneConfig = field(default_factory=TuneConfig)


def load_config(path: str | Path) -> ServerProfile:
    """Load a server profile from a YAML file."""
    filepath = Path(path)
    if not filepath.exists():
        raise FileNotFoundError(f"Config file not found: {filepath}")

    with filepath.open() as f:
        raw: dict[str, Any] = yaml.safe_load(f) or {}
    if not isinstance(raw, dict):
        raise click.ClickException(f"Invalid config {filepath}: expected a YAML mapping")

    profile = ServerProfile(
        name=raw.get("name", filepath.stem),
        description=raw.get("description", ""),
    )

    try:
        if "health" in raw:
            profile.health = HealthConfig(**raw["health"])
        if "nginx" in raw:
            profile.nginx = NginxConfig(**raw["nginx"])
        if "postgres" in raw:
            profile.postgres = PostgresConfig(**raw["postgres"])
        if "firewall" in raw:
            profile.firewall = FirewallConfig(**raw["firewall"])
        if "fail2ban" in raw:
            profile.fail2ban = Fail2banConfig(**raw["fail2ban"])
        if "tune" in raw:
            profile.tune = TuneConfig(**raw["tune"])
    except TypeError as exc:  # unknown key or non-mapping section
        raise click.ClickException(f"Invalid config {filepath}: {exc}") from exc

    return profile


def get_config(ctx: click.Context) -> ServerProfile:
    """Retrieve the active ServerProfile from Click context, or return defaults."""
    if ctx.obj and "config" in ctx.obj:
        return ctx.obj["config"]
    return ServerProfile()
