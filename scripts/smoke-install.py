"""Build a wheel and exercise its installed CLI outside the checkout."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]


def main(work: Path, wheel: Path | None = None) -> None:
    def uv(*args: str) -> None:
        subprocess.run(["uv", *args], cwd=work, check=True)

    if wheel is None:
        uv("build", "--wheel", "--out-dir", str(work), str(ROOT))
        wheel, = work.glob("bastion-*.whl")
    uv("venv", "--python", sys.executable, "env")
    uv("pip", "install", "--python", "env/bin/python", str(wheel))

    # Exclude the checkout, user site, and real sudo/sysctl from CLI execution.
    env = {"HOME": str(work), "PATH": str(work / "env/bin"), "PYTHONNOUSERSITE": "1"}

    def cli(*args: str) -> str:
        return subprocess.check_output(
            ["bastion", *args], cwd=work, env=env, text=True, timeout=15
        )

    version = wheel.name.split("-")[1]
    if not cli("--version").strip().endswith(f"version {version}"):
        raise RuntimeError("CLI and wheel versions disagree")
    if "health" not in cli("--help"):
        raise RuntimeError("Missing health command")

    setup = json.loads(cli("--json", "--dry-run", "health", "setup"))
    if setup["data"]["setup"]["applied"] or "doctor" not in cli("health", "--help"):
        raise RuntimeError("Invalid collector setup preview or missing doctor")
    for filename in ("collect-metrics.py", "install-metrics.sh"):
        installed = next(work.glob("env/lib/python*/site-packages")) / "bastion/packaging" / filename
        if installed.read_bytes() != (ROOT / "packaging" / filename).read_bytes():
            raise RuntimeError(f"Collector mismatch for {filename}")

    (work / "profile.yaml").write_text(
        "tune:\n  sysctl_conf: /example/smoke.conf\n  limits_conf: /example/limits.conf\n"
    )
    for preset in ("webserver", "database"):
        report = json.loads(cli("--profile", "profile.yaml", "--dry-run", "--json",
                                "tune", "apply", preset, "--force"))
        commands = {m["text"] for m in report["messages"] if m["level"] == "dry-run"}
        if not report["ok"] or not {"sudo tee /example/smoke.conf",
                                    "sudo tee /example/limits.conf"} <= commands:
            raise RuntimeError(f"Invalid dry run for {preset}")

    # Only the installed venv is on PATH. Skip the absolute-path apt probe.
    (work / "monitor.yaml").write_text("health:\n  skip_checks: [updates]\n")
    (work / "invalid.yaml").write_text("health: [")
    for profile, code in (("monitor.yaml", 3), ("invalid.yaml", 1), ("missing.yaml", 2)):
        proc = subprocess.run(
            ["bastion", "--json", "--profile", profile, "health", "status", "--monitor"],
            cwd=work, env=env, capture_output=True, text=True, timeout=15,
        )
        report = json.loads(proc.stdout)
        if proc.returncode != code or report["ok"] != (code == 3):
            raise RuntimeError(f"Unexpected monitoring result for {profile}")
        if code == 3 and report["data"]["health"]["overall"] != "unknown":
            raise RuntimeError("Missing host tools must produce an unknown verdict")

    for source in (ROOT / "src/bastion/templates").rglob("*"):
        if source.suffix in {".sh", ".conf"}:
            installed = next(work.glob("env/lib/python*/site-packages")) / source.relative_to(ROOT / "src")
            if installed.read_bytes() != source.read_bytes():
                raise RuntimeError(f"Template mismatch for {source.name}")
    print(f"Standalone installation passed for {wheel.name}")


if __name__ == "__main__":
    with TemporaryDirectory(prefix="bastion-smoke-") as directory:
        main(Path(directory), Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None)
