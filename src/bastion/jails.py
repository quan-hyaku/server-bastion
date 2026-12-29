"""Strict parsers shared by the administrative and health commands."""

import ipaddress
import re

JAIL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


def field(text: str, label: str) -> str:
    values = re.findall(r"^[ |\t`+-]*" + re.escape(label) + r":[ \t]*(.*)$", text, re.M)
    if len(values) != 1:
        raise ValueError(label)
    return values[0].strip()


def jail_names(text: str) -> list[str]:
    raw = field(text, "Jail list")
    names = [item.strip() for item in raw.split(",")] if raw else []
    if any(not JAIL.fullmatch(item) for item in names) or len(names) != len(set(names)):
        raise ValueError("Invalid jail list")
    if "Number of jail:" in text and field(text, "Number of jail") != str(len(names)):
        raise ValueError("Inconsistent jail count")
    return names


def members(text: str) -> set:
    banned = {ipaddress.ip_address(item) for item in field(text, "Banned IP list").split()}
    if field(text, "Currently banned") != str(len(banned)):
        raise ValueError("Inconsistent ban count")
    return banned
