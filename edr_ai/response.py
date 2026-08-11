from __future__ import annotations

import ipaddress
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class AdapterStatus:
    provider: str
    state: str
    detail: str
    evidence: dict


class AntivirusAdapter:
    name = "unknown"

    def status(self) -> AdapterStatus:
        raise NotImplementedError

    def scan(self, path: Path, timeout: int = 300) -> dict:
        raise NotImplementedError


class DefenderAdapter(AntivirusAdapter):
    name = "microsoft_defender"

    def __init__(self, runner: Callable = subprocess.run, executable: str | None = None):
        self.runner = runner
        self.executable = executable or shutil.which("MpCmdRun.exe")

    def status(self) -> AdapterStatus:
        if not self.executable:
            return AdapterStatus(self.name, "Not configured",
                                 "The supported Defender command interface was not found.", {})
        try:
            result = self.runner(
                [self.executable, "-?"],
                capture_output=True, text=True, timeout=20, check=False,
            )
            state = "Configured and verified" if result.returncode == 0 else "Configured but unavailable"
            return AdapterStatus(self.name, state, "Defender command health check completed.",
                                 {"return_code": result.returncode,
                                  "command_interface": result.stdout.strip()[:200]})
        except (OSError, subprocess.SubprocessError) as exc:
            return AdapterStatus(self.name, "Configured but unavailable", type(exc).__name__, {})

    def scan(self, path: Path, timeout: int = 300) -> dict:
        target = path.resolve(strict=True)
        if not target.is_file() or target.is_symlink():
            raise ValueError("antivirus scan target must be a regular non-symlink file")
        if not self.executable:
            return {"provider": self.name, "state": "Not configured",
                    "clean": None, "detail": "Provider unavailability is not a clean result."}
        result = self.runner(
            [self.executable, "-Scan", "-ScanType", "3", "-File", str(target),
             "-DisableRemediation"],
            capture_output=True, text=True, timeout=max(10, min(timeout, 1800)), check=False,
        )
        # Defender documents 0 as no malware found and 2 as malware found.
        return {"provider": self.name, "state": "Configured and verified",
                "clean": result.returncode == 0,
                "detected": result.returncode == 2,
                "return_code": result.returncode}


class ClamAvAdapter(AntivirusAdapter):
    name = "clamav"

    def __init__(self, runner: Callable = subprocess.run, executable: str | None = None):
        self.runner = runner
        self.executable = executable or shutil.which("clamscan")

    def status(self) -> AdapterStatus:
        if not self.executable:
            return AdapterStatus(self.name, "Not configured", "clamscan is not installed.", {})
        try:
            result = self.runner([self.executable, "--version"], capture_output=True,
                                 text=True, timeout=10, check=False)
            state = "Configured and verified" if result.returncode == 0 else "Configured but unavailable"
            return AdapterStatus(self.name, state, "ClamAV version probe completed.",
                                 {"version": result.stdout.strip()[:200]})
        except (OSError, subprocess.SubprocessError) as exc:
            return AdapterStatus(self.name, "Configured but unavailable", type(exc).__name__, {})

    def scan(self, path: Path, timeout: int = 300) -> dict:
        target = path.resolve(strict=True)
        if not target.is_file() or target.is_symlink():
            raise ValueError("antivirus scan target must be a regular non-symlink file")
        if not self.executable:
            return {"provider": self.name, "state": "Not configured", "clean": None}
        result = self.runner([self.executable, "--no-summary", "--", str(target)],
                             capture_output=True, text=True,
                             timeout=max(10, min(timeout, 1800)), check=False)
        return {"provider": self.name, "state": "Configured and verified",
                "clean": result.returncode == 0, "detected": result.returncode == 1,
                "return_code": result.returncode}


class WindowsFirewallAdapter:
    """Produces safe previews. Execution requires an injected, explicitly authorized runner."""

    def __init__(self, allowlist: tuple[str, ...] = (), management_networks: tuple[str, ...] = ()):
        self.allowlist = {str(ipaddress.ip_address(item)) for item in allowlist}
        self.management_networks = tuple(ipaddress.ip_network(item, strict=False)
                                         for item in management_networks)

    def preview_block(self, address: str, evidence_id: str, duration_minutes: int) -> dict:
        ip = ipaddress.ip_address(address)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise ValueError("protected local or special-purpose addresses cannot be blocked")
        if ip.is_private:
            raise ValueError("private/local network addresses require an out-of-band policy review")
        if str(ip) in self.allowlist or any(ip in network for network in self.management_networks):
            raise ValueError("address is protected by an allow-list or management network")
        if not evidence_id.strip():
            raise ValueError("source evidence is required")
        duration = max(1, min(int(duration_minutes), 1440))
        rule_id = f"EDR-AI-{uuid.uuid4().hex[:12].upper()}"
        return {
            "state": "confirmation_required", "rule_id": rule_id,
            "display_name": f"EDR-AI temporary block {rule_id}",
            "remote_address": str(ip), "direction": "Inbound", "action": "Block",
            "duration_minutes": duration, "evidence_id": evidence_id[:200],
            "automatic": False,
            "rollback": f"Remove only the firewall rule with unique ID {rule_id}.",
        }
