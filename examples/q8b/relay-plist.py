"""Render a per-user launchd job to stdout without changing the live relay."""

import ipaddress
import plistlib
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: relay-plist.py Q8B_TAILSCALE_IPV4")

host = ipaddress.IPv4Address(sys.argv[1])
if host not in ipaddress.IPv4Network("100.64.0.0/10"):
    raise SystemExit("expected a Tailscale IPv4 address")

ipc = Path.home() / ".local/share/iota/q8b/ipc"
plistlib.dump(
    {
        "Label": "net.iota.q8b-ipc",
        "ProgramArguments": [str(ipc / "connect-agent.sh")],
        "EnvironmentVariables": {"IOTA_AGENT_HOST": str(host)},
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 8,
        "StandardErrorPath": str(ipc / "relay.log"),
    },
    sys.stdout.buffer,
)
