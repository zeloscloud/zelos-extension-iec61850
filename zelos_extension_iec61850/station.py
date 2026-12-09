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
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import decode, pkg
from .capture import ConfigError

logger = logging.getLogger(__name__)

DEFAULT_PORT = 102
#: One stop: settings written back, blocks released, the association concluded.
#: Stations stop side by side, so this is the bound for all of them.
STOP_TIMEOUT_S = 3.0
#: Each join around the stops. The supervisor kills the extension 5 s after
#: asking it to stop: both joins and the stops stay under 3.5 s.
_JOIN_S = 0.2
#: How often state and warnings are carried to the log.
_POLL_S = 0.5
#: A warning about the same thing is logged again no sooner than this.
_REPEAT_S = 60.0
#: Messages can carry values: past this many, those gone quiet are forgotten.
_SAID_MAX = 512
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


def _checked(
    value: Any,
    kind: type | tuple[type, ...],
    want: str,
    what: str,
    ok: Callable[[Any], Any] = lambda _value: True,
) -> Any:
    """`value` when it is a `kind` that `ok` accepts. Raises ConfigError naming `what`."""
    # True is an int in Python: a number does not take true or false.
    if (
        not isinstance(value, kind)
        or (kind is not bool and isinstance(value, bool))
        or not ok(value)
    ):
        raise ConfigError(f"{what} must be {want}, not {value!r}.")
    return value


def _option(
    owner: dict,
    key: str,
    kind: type | tuple[type, ...],
    want: str,
    where: str,
    default: Any,
    ok: Callable[[Any], Any] = lambda _value: True,
) -> Any:
    """`owner[key]`, checked; `default` when absent or null."""
    value = owner.get(key)
    return default if value is None else _checked(value, kind, want, f"{where}'{key}'", ok)


def _positive(seconds: float) -> bool:
    try:
        return 0 < float(seconds) < math.inf
    except OverflowError:  # an integer past a float
        return False


def _server(entry: Any, i: int, catch_up: bool) -> ServerConfig:
    _checked(entry, dict, "an object", f"Server {i}")
    host = _option(entry, "host", str, "a string", f"Server {i}: ", "").strip()
    if not host:
        raise ConfigError(f"Server {i}: an MMS server needs a 'host'.")
    name = _option(entry, "name", str, "a string", f"Server {i} ({host}): ", "").strip() or host
    where = f"Server {i} ({name}): "
    reports = tuple(
        _checked(ref, str, "a non-empty string", f"{where}'reports' item {n}", str.strip).strip()
        for n, ref in enumerate(_option(entry, "reports", list, "a list", where, []), 1)
    )
    reads = []
    for n, read in enumerate(_option(entry, "reads", list, "a list", where, []), 1):
        item = f"{where}'reads' item {n}"
        _checked(read, dict, "an object", item)
        ref = _checked(read.get("ref"), str, "a non-empty string", f"{item} 'ref'", str.strip)
        interval = _option(
            read, "interval_s", (int, float), "a number above 0", f"{item} ", 1.0, _positive
        )
        reads.append((ref.strip(), float(interval)))
    server = ServerConfig(
        host=host,
        port=_option(
            entry,
            "port",
            int,
            "a whole number from 1 to 65535",
            where,
            DEFAULT_PORT,
            lambda port: 1 <= port <= 65535,
        ),
        name=pkg.sanitize_name(name) or name,
        reports=reports,
        reads=tuple(reads),
        write_block_settings=_option(
            entry, "write_block_settings", bool, "true or false", where, False
        ),
        catch_up=catch_up,
    )
    if not server.reports and not server.reads:
        raise ConfigError(
            f"{where}nothing to acquire. Add a report control block or "
            "a read; the 'Browse Server' action lists what the server has."
        )
    return server


def parse_servers(config: dict) -> list[ServerConfig]:
    """The config's `servers`. Raises ConfigError naming the entry and the key.

    Types are checked, never coerced: a string is not a boolean or a number.
    References are checked by the Station when it is built.
    """
    advanced = _option(config, "advanced", dict, "an object", "", {})
    skip = _option(advanced, "skip_buffered_reports", bool, "true or false", "Advanced: ", True)
    servers: list[ServerConfig] = []
    for i, entry in enumerate(_option(config, "servers", list, "a list", "", []), 1):
        server = _server(entry, i, catch_up=not skip)
        devices = {_device(ref) for ref in (*server.reports, *(r for r, _ in server.reads))}
        for other in servers:
            if other.name == server.name:
                raise ConfigError(
                    f"Server {i}: a server named {server.name!r} is already configured."
                )
            taken = {_device(ref) for ref in (*other.reports, *(r for r, _ in other.reads))}
            if shared := sorted(devices & taken):
                raise ConfigError(
                    f"Server {i} ({server.name}): logical device {shared[0]} is named in the "
                    f"'reports' or 'reads' of both this server and server {other.name}. "
                    "A logical device name may be configured on one server only."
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
        self._stop_asked = False
        self._ended_said = False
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
        """Release the blocks and end the association in order, within `timeout`.

        What the stop itself said is left for `log_warnings`.
        """
        self._stop_asked = True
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
        ended = status["state"] == "stopped" and status["last_error_code"]
        if ended and not self._stop_asked and not self._ended_said:
            self._ended_said = True
            logger.error(
                "%s: acquisition ended on its own (%s): %s. Restart the extension to "
                "acquire from this server again.",
                self.name,
                status["last_error_code"],
                status["last_error"],
            )
        self.log_warnings()

    def log_warnings(self) -> None:
        """Log the Station's warnings since the last call. Never waits on a stop,
        as its status does."""
        for warning in self._station.warnings():
            about = warning["block"] or warning["reference"]
            self._say(
                (warning["code"], warning["block"], warning["reference"]),
                _LEVELS.get(warning["severity"], logging.WARNING),
                f"{about}: {warning['message']}" if about else warning["message"],
            )

    def _say(self, what: tuple, level: int, message: str) -> None:
        """Log `message`, unless the same message about `what` was logged within
        `_REPEAT_S`."""
        now = time.monotonic()
        key = (*what, message)
        quiet_until, held = self._said.get(key, (0.0, 0))
        if now < quiet_until:
            self._said[key] = (quiet_until, held + 1)
            return
        if len(self._said) >= _SAID_MAX:
            self._said = {k: v for k, v in self._said.items() if now < v[0]}
        self._said[key] = (now + _REPEAT_S, 0)
        again = f" ({held} more like it since last logged)" if held else ""
        logger.log(level, "%s: %s%s", self.name, message, again)


class Stations:
    """Every configured server: started together, logged from one thread,
    stopped side by side."""

    def __init__(self, configs: list[ServerConfig], source: Any = None) -> None:
        self.all = [MmsStation(config, source) for config in configs]
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._failed: set[tuple[str, type]] = set()  # log failures already said

    def start(self) -> None:
        for station in self.all:
            station.start()
        if self.all:
            self._thread = threading.Thread(target=self._drain, name="mms-log", daemon=True)
            self._thread.start()

    def _drain(self) -> None:
        while not self._stopping.wait(_POLL_S):
            for station in self.all:
                self._logged(station, station.poll)

    def _logged(self, station: MmsStation, step: Callable[[], None]) -> None:
        """Run a log step. What it raises is logged once by type, never raised:
        the log outlives it."""
        try:
            step()
        except Exception as exc:
            if (station.name, type(exc)) not in self._failed:
                self._failed.add((station.name, type(exc)))
                logger.error(
                    "%s: its log could not be read (%s: %s); still trying.",
                    station.name,
                    type(exc).__name__,
                    exc,
                )

    def stop(self, timeout: float = STOP_TIMEOUT_S) -> None:
        """Stop every station side by side, then log what the stops said.

        Returns within `timeout` and two joins of `_JOIN_S`, whatever a server
        or a Station does.
        """
        self._stopping.set()
        if self._thread is not None:
            self._thread.join(_JOIN_S)  # before the stops: a poll waits one out
        stops = [threading.Thread(target=s.stop, args=(timeout,), daemon=True) for s in self.all]
        for thread in stops:
            thread.start()
        deadline = time.monotonic() + timeout + _JOIN_S
        for station, thread in zip(self.all, stops, strict=True):
            thread.join(max(0.0, deadline - time.monotonic()))
            if thread.is_alive():
                logger.warning(
                    "%s: the stop has not returned after %gs; left as it is.",
                    station.name,
                    timeout + _JOIN_S,
                )
            self._logged(station, station.log_warnings)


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
