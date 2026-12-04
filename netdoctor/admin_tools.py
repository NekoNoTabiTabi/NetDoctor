"""Offline-testable continuous ping and traceroute helpers."""
from __future__ import annotations
import ipaddress
import platform
import re
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional

from . import pinger


@dataclass
class PingMonitorResult:
    ip: str
    sent: int = 0
    received: int = 0
    lost: int = 0
    samples: list[Optional[float]] = field(default_factory=list)
    intermittent: bool = False

    @property
    def min_ms(self):
        values = [x for x in self.samples if x is not None]
        return round(min(values), 2) if values else None

    @property
    def avg_ms(self):
        values = [x for x in self.samples if x is not None]
        return round(sum(values) / len(values), 2) if values else None

    @property
    def max_ms(self):
        values = [x for x in self.samples if x is not None]
        return round(max(values), 2) if values else None


def continuous_ping(ip: str, stop_event: threading.Event,
                    on_sample: Optional[Callable[[Optional[float], str], None]] = None,
                    interval_s: float = 1.0, timeout_s: float = 2.0,
                    run_command: Optional[Callable] = None,
                    system: Optional[str] = None) -> PingMonitorResult:
    """Ping until stopped. A sample is a float latency or None for RTO."""
    ip = pinger.validate_ipv4(ip)
    result = PingMonitorResult(ip=ip)
    run_command = run_command or subprocess.run
    outcomes = []
    while not stop_event.is_set():
        cmd = pinger.build_ping_command(ip, 1, timeout_s, system=system)
        try:
            proc = run_command(cmd, capture_output=True, text=True,
                               timeout=timeout_s + 2)
            output = proc.stdout or ""
        except subprocess.TimeoutExpired as exc:
            output = exc.stdout or ""
            if isinstance(output, bytes):
                output = output.decode(errors="replace")
        except OSError as exc:
            raise RuntimeError(f"Could not run ping. Check that the ping utility is installed and available in PATH: {exc}") from exc
        times = pinger.parse_ping_output(output)
        latency = times[0] if times else None
        result.sent += 1
        result.samples.append(latency)
        outcomes.append(latency is not None)
        if latency is None:
            result.lost += 1
            label = "RTO"
        else:
            result.received += 1
            label = f"{latency:.2f} ms"
        # Alternating success/timeout over at least three observations.
        if len(outcomes) >= 3:
            result.intermittent = any(outcomes[i] == outcomes[i - 2] != outcomes[i - 1]
                                      for i in range(2, len(outcomes)))
        if on_sample:
            on_sample(latency, label)
        if stop_event.wait(max(0.0, interval_s)):
            break
    return result


@dataclass(frozen=True)
class TraceHop:
    hop: int
    ip: str
    ms: str


def validate_trace_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError as exc:
        raise ValueError(f"Enter a valid IPv4 or IPv6 address before tracing: {value!r}") from exc


def build_traceroute_command(ip: str, system: Optional[str] = None) -> list[str]:
    ip = validate_trace_ip(ip)
    system = system or platform.system()
    if system == "Windows":
        return ["tracert", "-d", "-h", "20", "-w", "1000", ip]
    return ["traceroute", "-n", "-m", "20", "-w", "1", ip]


_RTT = re.compile(r"(\d+(?:[.,]\d+)?)\s*ms", re.I)


def parse_traceroute_output(output: str) -> list[TraceHop]:
    """Parse Windows tracert and Linux/macOS traceroute lines into hop rows."""
    rows = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        number, body = int(match.group(1)), match.group(2)
        ip = "*" if "*" in body else "-"
        for token in re.findall(r"[0-9A-Fa-f:.]+", body):
            try:
                ip = str(ipaddress.ip_address(token))
                break
            except ValueError:
                continue
        times = [float(x.replace(",", ".")) for x in _RTT.findall(body)]
        ms = f"{sum(times) / len(times):.2f}" if times else "Timeout"
        rows.append(TraceHop(number, ip, ms))
    return rows


def run_traceroute(ip: str, run_command: Optional[Callable] = None,
                   system: Optional[str] = None) -> list[TraceHop]:
    cmd = build_traceroute_command(ip, system)
    run_command = run_command or subprocess.run
    try:
        proc = run_command(cmd, capture_output=True, text=True, timeout=70)
    except FileNotFoundError as exc:
        utility = "tracert" if cmd[0] == "tracert" else "traceroute"
        raise RuntimeError(f"The '{utility}' utility was not found. Install it or add it to PATH, then try again.") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"Could not run traceroute: {exc}. Check the network connection and try again.") from exc
    return parse_traceroute_output(proc.stdout or "")
