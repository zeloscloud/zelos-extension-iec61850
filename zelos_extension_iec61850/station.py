"""MMS acquisition: one `zelos_packet.iec61850.Station` per configured server.

The Station connects, enables the report control blocks, polls the reads,
reconnects and writes the trace rows itself:

    <LD>/<LN>/<DO>          one row per report or read that carried the data object
    <LD>/LLN0/RP|BR/<rcb>   one row per report received
    <name>/connection       one row per change of the connection

This module maps the configuration onto it, starts and stops the stations
within the shutdown bound, and carries their state and warnings to the status
action and the log. Nothing else in the extension imports the MMS client.
"""

from __future__ import annotations

import importlib
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any

from . import decode, pkg
from .capture import ConfigError

logger = logging.getLogger(__name__)

DEFAULT_PORT = 102
#: One stop: settings written back, blocks released, the association concluded.
#: Stations stop side by side, so this is the bound for all of them.
STOP_TIMEOUT_S = 5.0
#: How often state and warnings are carried to the log.
_POLL_S = 0.5
#: A warning about the same thing is logged again no sooner than this.
_REPEAT_S = 60.0
_LEVELS = {"info": logging.INFO, "warning": logging.WARNING}
#: The Station's states as the status action names them.
_STATES = {"idle": "stopped", "lost": "reconnecting", "waiting_to_retry": "reconnecting"}


def client() -> Any:
    """`zelos_packet.iec61850`, or one legible refusal when the package lacks it."""
    if not pkg.available():
        raise RuntimeError(pkg.skip_reason())
    try:
        return importlib.import_module("zelos_packet.iec61850")
    except ImportError:
        raise RuntimeError(
            "MMS servers need a zelos-packet with the IEC 61850 MMS client "
            f"(zelos_packet.iec61850); installed {decode.installed_version()}."
        ) from None


@dataclass(frozen=True)
class ServerConfig:
    """One IEC 61850 server, as configured."""

    host: str
    port: int = DEFAULT_PORT
    name: str = ""  # the connection event's prefix; the Station sanitizes it
    reports: tuple[str, ...] = ()  # LD/LLN0$RP$name, LD/LLN0$BR$name
    reads: tuple[tuple[str, float], ...] = ()  # (reference, interval s)
    write_block_settings: bool = False
    catch_up: bool = False  # take everything a buffered block holds at start


def _device(ref: str) -> str:
    return ref.partition("/")[0].strip()


def parse_servers(config: dict) -> list[ServerConfig]:
    """The config's `servers`. Raises ConfigError naming the entry.

    References are checked by the Station when it is built.
    """
    catch_up = not (config.get("advanced") or {}).get("skip_buffered_reports", True)
    servers: list[ServerConfig] = []
    for i, entry in enumerate(config.get("servers") or [], 1):
        where = f"Server {i}"
        host = str(entry.get("host") or "").strip()
        if not host:
            raise ConfigError(f"{where}: an MMS server needs a 'host'.")
        name = str(entry.get("name") or "").strip() or host
        try:
            server = ServerConfig(
                host=host,
                port=int(entry.get("port") or DEFAULT_PORT),
                name=pkg.sanitize_name(name) or name,
                reports=tuple(r.strip() for r in entry.get("reports") or [] if r.strip()),
                reads=tuple(
                    (str(r.get("ref") or "").strip(), float(r.get("interval_s", 1.0)))
                    for r in entry.get("reads") or []
                ),
                write_block_settings=bool(entry.get("write_block_settings")),
                catch_up=catch_up,
            )
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{where} ({host}): {exc}") from exc
        if not server.reports and not server.reads:
            raise ConfigError(
                f"{where} ({host}): nothing to acquire. Add a report control block or "
                "a read; the 'Browse Server' action lists what the server has."
            )
        devices = {_device(ref) for ref in (*server.reports, *(r for r, _ in server.reads))}
        for other in servers:
            if other.name == server.name:
                raise ConfigError(f"{where}: a server named {server.name!r} is already configured.")
            taken = {_device(ref) for ref in (*other.reports, *(r for r, _ in other.reads))}
            if shared := sorted(devices & taken):
                raise ConfigError(
                    f"{where}: logical device {shared[0]} is also read from {other.name}. "
                    "Names must be unique in one station; remove one of the servers."
                )
        servers.append(server)
    return servers


class MmsStation:
    """One server's Station: its lifecycle, its status, and its log lines."""

    def __init__(self, config: ServerConfig, source: Any = None) -> None:
        self.config = config
        mms = client()
        self._timeout = mms.StationStopTimeout
        try:
            self._station = mms.Station(
                config.host,
                config.port,
                blocks=list(config.reports),
                reads=list(config.reads),
                write_block_settings=config.write_block_settings,
                catch_up=config.catch_up,
                name=config.name or None,
                source=source,
            )
        except (ValueError, OverflowError) as exc:
            raise ConfigError(f"MMS server {config.name or config.host}: {exc}") from exc
        self.name: str = self._station.name
        self._connected = False
        self._reconnects = 0
        self._said: dict[tuple, tuple[float, int]] = {}  # what -> (quiet until, held back)

    def start(self) -> None:
        reports, reads = len(self.config.reports), len(self.config.reads)
        logger.info(
            "%s: connecting to %s:%d for %d report block%s, %d read%s",
            self.name,
            self.config.host,
            self.config.port,
            reports,
            "s"[: reports != 1],
            reads,
            "s"[: reads != 1],
        )
        self._station.start()

    def stop(self, timeout: float = STOP_TIMEOUT_S) -> None:
        """Release the blocks and end the association in order, within `timeout`."""
        try:
            self._station.stop(timeout)
        except self._timeout:
            owed = self._station.status()["owed"]
            logger.warning(
                "%s: no orderly stop within %gs (server unreachable or slow); dropped as it was.%s",
                self.name,
                timeout,
                f" Still holding the extension's settings: {', '.join(owed)}." if owed else "",
            )
        self.poll()  # what the stop itself said

    def status(self) -> dict[str, Any]:
        status = self._station.status()
        arrival = status.pop("last_arrival_unix_ns")
        state = status.pop("state")
        return {
            "name": self.name,
            "host": self.config.host,
            "port": self.config.port,
            "state": _STATES.get(state, state),
            "report_blocks": status.pop("enabled"),
            "last_rx_age_s": round((time.time_ns() - arrival) / 1e9, 3) if arrival else None,
            "last_error": status.pop("last_error") or "",
            **status,
        }

    def poll(self) -> None:
        """Log what happened since the last call: the connection, then the warnings."""
        status = self._station.status()
        if status["reconnects"] != self._reconnects:
            self._reconnects, self._connected = status["reconnects"], False
            self._say(
                ("lost", status["last_error_code"]),
                logging.WARNING,
                f"not connected: {status['last_error']}. Retrying.",
            )
        if status["state"] == "connected" and not self._connected:
            self._connected = True
            logger.info("%s: connected", self.name)
        for warning in self._station.warnings():
            about = warning["block"] or warning["reference"]
            self._say(
                (warning["code"], warning["block"], warning["reference"]),
                _LEVELS.get(warning["severity"], logging.WARNING),
                f"{about}: {warning['message']}" if about else warning["message"],
            )

    def _say(self, what: tuple, level: int, message: str) -> None:
        """Log `message`, unless the same thing was said within `_REPEAT_S`."""
        now = time.monotonic()
        quiet_until, held = self._said.get(what, (0.0, 0))
        if now < quiet_until:
            self._said[what] = (quiet_until, held + 1)
            return
        self._said[what] = (now + _REPEAT_S, 0)
        again = f" ({held} more like it since last logged)" if held else ""
        logger.log(level, "%s: %s%s", self.name, message, again)


class Stations:
    """Every configured server: started together, logged from one thread,
    stopped side by side."""

    def __init__(self, configs: list[ServerConfig], source: Any = None) -> None:
        self.all = [MmsStation(config, source) for config in configs]
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        for station in self.all:
            station.start()
        if self.all:
            self._thread = threading.Thread(target=self._drain, name="mms-log", daemon=True)
            self._thread.start()

    def _drain(self) -> None:
        while not self._stopping.wait(_POLL_S):
            for station in self.all:
                station.poll()

    def stop(self, timeout: float = STOP_TIMEOUT_S) -> None:
        self._stopping.set()
        if self._thread is not None:
            self._thread.join()
        stops = [threading.Thread(target=s.stop, args=(timeout,)) for s in self.all]
        for thread in stops:
            thread.start()
        for thread in stops:
            thread.join()


def _block_state(block: dict[str, Any]) -> str:
    """How a block stands, in a few words."""
    held = ["enabled"] if block["enabled"] else []
    if block["resv_tms"] == -1:
        held.append("assigned by configuration")
    elif block["resv_tms"]:
        held.append(f"reserved {block['resv_tms']}s")
    elif block["resv"]:
        held.append("reserved")
    return ", ".join(held) or ("free" if block["free"] else "unknown")


def browse(host: str, port: int = DEFAULT_PORT) -> dict[str, dict[str, list]]:
    """What a server offers, by logical device: its data sets with their member
    count and its report control blocks (data set, whether enabled, whether
    free to take). One short association, nothing written.

    Raises:
        ConnectionError: no connection or no association.
    """
    found = client().browse(host, port)
    return {
        device["name"]: {
            "data_sets": [
                {
                    "ref": data_set["name"],
                    "members": None if data_set["members"] is None else len(data_set["members"]),
                }
                for data_set in device["data_sets"]
            ],
            "report_blocks": [
                {
                    "ref": block["name"],
                    "buffered": block["buffered"],
                    "data_set": block["data_set"] or "",
                    "enabled": bool(block["enabled"]),
                    "free": block["free"],
                    "state": _block_state(block),
                }
                for block in device["blocks"]
            ],
        }
        for device in found["devices"]
    }
