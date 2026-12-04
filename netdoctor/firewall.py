"""Windows Firewall rules owned by this NetDoctor installation only."""
from __future__ import annotations
import datetime
import ipaddress
import platform
import subprocess
from pathlib import Path
from typing import Callable, Optional

from . import config

AUDIT_PATH = config.DATA_DIR / "audit.log"
PREFIX = "NetDoctor-"

class FirewallError(Exception):
    pass

class FirewallUnavailableError(FirewallError):
    pass


def _validate_target(ip: str, gateway: Optional[str], local_ip: Optional[str]) -> str:
    try:
        target = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError as exc:
        raise FirewallError("The selected device IP address is invalid.") from exc
    protected = {str(x) for x in (gateway, local_ip) if x}
    if target in protected:
        raise FirewallError("For safety, NetDoctor will not block the gateway or this computer's own IP.")
    return target


def _run(cmd, runner):
    try:
        result = runner(cmd, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FirewallError(f"Could not run Windows Firewall command: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if "access is denied" in detail.lower() or "requires elevation" in detail.lower() or result.returncode in (5, 740):
            raise FirewallError("Windows Firewall changes require administrator rights. Restart NetDoctor as Administrator, then try again.")
        raise FirewallError(f"Windows Firewall did not apply the rule: {detail or 'unknown error'}")
    return result


def _audit(who: str, action: str, ip: str, path: Path | str = AUDIT_PATH):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{stamp}\t{who}\t{action}\t{ip}\n")


def block_ip(ip: str, who: str, gateway: Optional[str] = None,
             local_ip: Optional[str] = None, system: Optional[str] = None,
             runner: Optional[Callable] = None, audit_path: Path | str = AUDIT_PATH) -> str:
    if (system or platform.system()) != "Windows":
        raise FirewallUnavailableError("Blocking is unavailable on this operating system. This action is supported only on Windows.")
    target = _validate_target(ip, gateway, local_ip)
    runner = runner or subprocess.run
    base = f"{PREFIX}Block-{target}"
    commands = [
        ["netsh", "advfirewall", "firewall", "add", "rule", f"name={base}-In",
         "dir=in", "action=block", f"remoteip={target}", "enable=yes"],
        ["netsh", "advfirewall", "firewall", "add", "rule", f"name={base}-Out",
         "dir=out", "action=block", f"remoteip={target}", "enable=yes"],
    ]
    applied = []
    try:
        for cmd in commands:
            _run(cmd, runner)
            applied.append(cmd[5])  # exact rule name=... argument
    except FirewallError:
        # Avoid leaving a half-applied inbound/outbound block if the second
        # rule fails. Rollback is best-effort; the original error is retained.
        for rule_arg in applied:
            try:
                _run(["netsh", "advfirewall", "firewall", "delete", "rule", rule_arg], runner)
            except FirewallError:
                pass
        raise
    _audit(who, "BLOCK", target, audit_path)
    return f"Block on this computer: rules added for {target}."


def allow_ip(ip: str, who: str, system: Optional[str] = None,
             runner: Optional[Callable] = None, audit_path: Path | str = AUDIT_PATH) -> str:
    if (system or platform.system()) != "Windows":
        raise FirewallUnavailableError("Blocking is unavailable on this operating system. This action is supported only on Windows.")
    target = _validate_target(ip, None, None)
    runner = runner or subprocess.run
    base = f"{PREFIX}Block-{target}"
    for suffix in ("In", "Out"):
        _run(["netsh", "advfirewall", "firewall", "delete", "rule",
              f"name={base}-{suffix}"], runner)
    _audit(who, "ALLOW", target, audit_path)
    return f"Block on this computer: NetDoctor rules removed for {target}."
