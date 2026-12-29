"""Build from the working tree, then exercise an upgrade and rollback in isolation."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tomllib
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
BASE = "32bcbcd6d9da8ca2feb262b37d558282544af0cb"


def execute(*args, cwd=ROOT, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True, timeout=180)


def release(work, out):
    previous = work / "previous"
    previous.mkdir()
    execute("git", "archive", "--output", work / "base.tar", BASE)
    execute("tar", "-xf", work / "base.tar", "-C", previous)
    execute("uv", "build", "--wheel", "--out-dir", work, previous)
    old, = work.glob("bastion-0.2.0-*.whl")
    execute("uv", "build", "--out-dir", out)
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    new, = out.glob(f"bastion-{version}-*.whl")
    source, = out.glob(f"bastion-{version}.tar.gz")
    subprocess.run([sys.executable, ROOT / "scripts/smoke-install.py", new], check=True)
    execute("uv", "venv", "--python", sys.executable, "migration", cwd=work)
    env = {"HOME": str(work), "PATH": str(work / "migration/bin"), "PYTHONNOUSERSITE": "1"}
    profile = work / "preserved.yaml"
    original = b"name: upgrade-check\npostgres:\n  port: 5555\n"
    profile.write_bytes(original)
    for wheel in (old, new, old):
        execute("uv", "pip", "install", "--python", "migration/bin/python", wheel, cwd=work)
        execute("uv", "pip", "check", "--python", "migration/bin/python", cwd=work)
        version = execute("bastion", "--version", cwd=work, env=env).strip()
        if not version.endswith(wheel.name.split("-")[1]):
            raise RuntimeError(version)
        preview = execute("bastion", "--profile", profile, "--dry-run", "postgres", "status",
                          cwd=work, env=env)
        if "5555" not in preview or profile.read_bytes() != original:
            raise RuntimeError("Profile migration failed")
        if wheel == new:
            output = execute("bastion", "--json", "--dry-run", "health", "status", cwd=work, env=env)
            if json.loads(output)["data"]["health"]["overall"] != "unknown":
                raise RuntimeError("Simulated host unexpectedly healthy")
        print(version, "profile preserved")
    checksums = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                        for path in (new, source))
    (out / "SHA256SUMS").write_text(checksums)


if __name__ == "__main__":
    destination = ROOT / "dist" / "candidate"
    destination.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="bastion-release-") as temp:
        release(Path(temp), destination)
