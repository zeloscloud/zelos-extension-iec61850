"""Free-floating GOOSE actions registered under ``IEC-61850/<name>``.

Same shape as the Packet extension: free functions (so ``choices=`` can
reference a module-level callable), a shared registry populated by ``cli/app.py``
at startup, and one global namespace rather than per-interface action paths.

Every action is read-only. GOOSE is subscribe-only here: nothing is ever
published onto the bus. MMS is read-only too: the only writes are to the
report control blocks the configuration names (reservation, options, enable).
"""

from __future__ import annotations

import inspect
import logging
import platform
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from zelos_sdk.actions import ActionsRegistry, action

from . import capture as capture_mod
from . import decode, pkg
from .demo import DEMO_PCAP

if TYPE_CHECKING:
    from .capture import CaptureSession
    from .station import MmsStation

logger = logging.getLogger(__name__)

#: Live capture sessions, keyed by interface name. Populated by `cli/app.py`.
CAPTURES: dict[str, CaptureSession] = {}
#: Running MMS servers, keyed by name. Populated by `cli/app.py`.
SERVERS: dict[str, MmsStation] = {}


def _replays() -> list[tuple[str, Any]]:
    """The running replay's decoder, as (name, decoder); live and replay never mix."""
    return sorted(capture_mod.REPLAYS.items())


def _sessions() -> tuple[list[CaptureSession], dict[str, Any] | None]:
    """Every running session, or a warning dict when there is none."""
    sessions = [CAPTURES[key] for key in sorted(CAPTURES)]
    if not sessions:
        return [], {
            "status": "warning",
            "message": "No live captures are running. Configure an interface and start "
            "the extension.",
        }
    return sessions, None


def _interface_choice(iface: dict[str, Any]) -> dict[str, str]:
    detail = []
    if isinstance(iface.get("is_up"), bool):
        detail.append("up" if iface["is_up"] else "down")
    if iface.get("is_loopback") is True:
        detail.append("loopback")
    addresses = iface.get("addresses") or []
    if addresses and isinstance(addresses[0], str):
        detail.append(addresses[0])
    choice = {"value": iface["name"], "detail": " · ".join(detail)}
    # Windows: "Ethernet 5 (Intel(R) ...)" reads better than \Device\NPF_{GUID}.
    if iface.get("description"):
        choice["label"] = iface["description"]
    return choice


def _interface_rank(iface: dict[str, Any]) -> tuple[int, str]:
    """Up non-loopback first, then up loopback, then down; names break ties."""
    up = iface.get("is_up") is True
    loopback = iface.get("is_loopback") is True
    return (0 if up and not loopback else 1 if up else 2, iface["name"])


def _scan_interfaces(build: Callable[[list[dict[str, Any]]], dict[str, Any]]) -> dict[str, Any]:
    try:
        return build(sorted(capture_mod.list_interfaces(), key=_interface_rank))
    except pkg.PacketPackageUnavailable as exc:
        return {"status": "error", "message": str(exc)}
    except Exception as exc:
        logger.exception("Failed to enumerate interfaces")
        return {"status": "error", "message": f"{type(exc).__name__}: {exc}"}


def _auto_config(interfaces: list[dict[str, Any]]) -> dict[str, Any]:
    picked = [
        i["name"] for i in interfaces if i.get("is_up") is True and i.get("is_loopback") is not True
    ]
    if not picked:
        return {"status": "error", "message": "No interface on this host is up and not loopback."}
    return {
        "status": "success",
        "config": {"interfaces": [{"interface": n} for n in picked]},
    }


@action(
    "Auto-configure",
    "A configuration that subscribes on every interface that is up and not loopback, "
    "for the config form's Auto-configure button. Review it, then save and start.",
    standalone=True,
    hidden=True,
    read_only=True,
)
def auto_config() -> dict[str, Any]:
    return _scan_interfaces(_auto_config)


@action(
    "List Interfaces",
    "Network interfaces on the machine running the agent, as choices for the "
    "config's 'Interface' field, which also accepts a name typed by hand.",
    standalone=True,
    hidden=True,
    read_only=True,
)
def list_interfaces() -> dict[str, Any]:
    return _scan_interfaces(
        lambda interfaces: {
            "status": "success",
            "choices": [_interface_choice(i) for i in interfaces],
        }
    )


@action(
    "Check Permissions",
    "Probe whether live capture is possible on this machine and, if not, return "
    "the exact command to fix it. Run this before the first Start: it runs "
    "without the extension running.",
    standalone=True,
    read_only=True,
)
@action.text(
    "interface",
    title="Interface",
    description="Optional. Defaults to the first interface that is up and not loopback.",
    required=False,
    default="",
    placeholder="eth0",
)
def check_permissions(interface: str = "") -> dict[str, Any]:
    result = capture_mod.probe_permissions(interface.strip() or None)
    result["status"] = "success" if result.get("can_capture") else "error"
    result["python"] = sys.executable
    result.setdefault("platform", platform.system())
    return result


@action(
    "List Control Blocks",
    "Every GOOSE control block seen on the running interfaces or replay: goID, gocbRef, "
    "datSet, APPID, publisher MAC, VLAN, stNum/sqNum/confRev, member names and "
    "types, frame and state-change counts, last heard, and whether it is alive "
    "(heard within its timeAllowedtoLive). Live values are in the trace.",
    read_only=True,
)
def list_gocbs() -> dict[str, Any]:
    """No interface parameter: a select left empty fails the SDK's choice check."""
    if replays := _replays():
        blocks = [{"interface": n, **b} for n, d in replays for b in decode.control_blocks(d)]
    else:
        sessions, err = _sessions()
        if err:
            return {**err, "control_blocks": []}
        blocks = [{"interface": s.name, **b} for s in sessions for b in s.control_blocks()]
    return {"status": "success", "control_blocks": blocks, "count": len(blocks)}


@action(
    "Get Status",
    "Per-interface read-loop counters (packets_read, kernel_drops, decode_stall_ms; "
    "for a remote device's interface remote_host, reconnects, connected, and "
    "kernel_drops empty while the host has not reported it) "
    "and GOOSE decoder counters (goose_frames, goose_malformed, goose_gocbs, "
    "goose_stnum_gaps, goose_sqnum_gaps, goose_tal_expired, goose_schema_changes). "
    "kernel_drops climbing means the kernel buffer is too small; goose_tal_expired "
    "climbing with no gaps means a publisher is late, not lost. status is error "
    "when a capture has ended or an MMS server has failed, warning while a "
    "remote link is down. Per MMS server: state "
    "(connecting, connected, reconnecting, failed), the enabled report control "
    "blocks, connects, reports, reads, rows, and the last error.",
    read_only=True,
)
def get_status() -> dict[str, Any]:
    if replays := _replays():
        rows = [{"name": n, "running": True, **decode.counters(d.metrics())} for n, d in replays]
        return {"status": "success", "interfaces": rows}
    servers = [s.status() for s in SERVERS.values()]
    sessions, err = _sessions()
    if err and not servers:
        return {**err, "interfaces": [], "servers": []}
    rows = [s.status() for s in sessions]
    if ended := [str(r["name"]) for r in rows if not r["running"]]:
        return {
            "status": "error",
            "message": f"Capture ended on {', '.join(ended)}: see its 'error' and the "
            "extension log. Restart the extension to capture again.",
            "interfaces": rows,
            "servers": servers,
        }
    if failed := [str(s["name"]) for s in servers if s["state"] == "failed"]:
        return {
            "status": "error",
            "message": f"MMS server {', '.join(failed)} stopped: see its 'last_error'. "
            "Fix the configuration and restart the extension.",
            "interfaces": rows,
            "servers": servers,
        }
    if down := [str(r["name"]) for r in rows if r.get("connected") is False]:
        return {
            "status": "warning",
            "message": f"Remote link down on {', '.join(down)}: not capturing, reconnecting.",
            "interfaces": rows,
            "servers": servers,
        }
    return {"status": "success", "interfaces": rows, "servers": servers}


@action(
    "Browse Server",
    "Connect to an IEC 61850 server over MMS and list what it offers: logical "
    "devices, data sets with their member count, and report control blocks with "
    "their data set and whether another client holds them. Copy a block's "
    "reference into the server's 'Report Control Blocks'. Reads only.",
    timeout=60.0,
    standalone=True,
    read_only=True,
)
@action.text("host", title="Host", description="IP address or host name of the IED")
@action.number("port", title="Port", required=False, default=102, minimum=1, maximum=65535)
def browse(host: str, port: int = 102) -> dict[str, Any]:
    from . import mms

    try:
        devices = mms.browse(host.strip(), int(port))
    except mms.MmsError as exc:
        return {"status": "error", "message": str(exc)}
    return {"status": "success", "logical_devices": devices}


@action(
    "Convert Pcap",
    "Convert a .pcap/.pcapng file, optionally gzip or zstd compressed, to a Zelos "
    "trace (.trz) of its GOOSE traffic. Runs without the extension running: no "
    "capture handle, no interface, no privileges, and no agent.",
    timeout=1800.0,
    standalone=True,
    read_only=True,
)
@action.text(
    "input_file",
    title="Capture file",
    description="Source .pcap or .pcapng, optionally gzip or zstd compressed",
    widget="file_path_picker",
)
@action.text(
    "output_file",
    title="Output (.trz)",
    description="Defaults to the input's name with a .trz suffix",
    required=False,
    default="",
    widget="file_path_picker",
)
@action.text(
    "scl",
    title="SCL file",
    description="SCD or CID file to name and type dataset members by",
    required=False,
    default="",
    widget="file_path_picker",
)
@action.boolean(
    "force", title="Overwrite existing output", required=False, default=False, widget="toggle"
)
def convert_pcap(
    input_file: str, output_file: str = "", scl: str = "", force: bool = False
) -> dict[str, Any]:
    """Shares `converter.convert_pcap` with the `convert` CLI command. Failures
    raise: a standalone action's exit status is how the caller learns it failed."""
    from .converter import convert_pcap as _convert
    from .converter import resolve_output

    source = Path(input_file).expanduser()
    if not source.is_file():
        raise FileNotFoundError(f"Input file not found: {source}")
    goose = decode.parse_goose({"scl": scl})
    destination = resolve_output(
        source, Path(output_file).expanduser() if output_file.strip() else None, overwrite=force
    )
    return _convert(source, destination, goose=goose)


@action(
    "Demo Capture Path",
    "Where the bundled demo capture is on the machine running the agent. Paste it "
    "into Advanced > Replay PCAP File to try the extension without hardware.",
    standalone=True,
    read_only=True,
)
def demo_capture_path() -> dict[str, Any]:
    return {"status": "success", "path": str(DEMO_PCAP)}


def register_actions(registry: ActionsRegistry) -> list[str]:
    """Register every ``@action``-decorated free function by its bare name.

    The ``IEC-61850/`` prefix consumers see comes from
    ``zelos_sdk.init(name=ACTION_PREFIX, actions=True)``.
    """
    module = sys.modules[__name__]
    registered: list[str] = []
    for name, obj in inspect.getmembers(module):
        if name.startswith("_"):
            continue
        if inspect.isfunction(obj) and hasattr(obj, "_action"):
            registry.register(obj, name=name)
            registered.append(name)
    logger.info("Registered %d GOOSE actions", len(registered))
    return registered
