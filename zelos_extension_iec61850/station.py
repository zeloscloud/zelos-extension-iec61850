"""MMS acquisition into the station tree: one thread per configured server.

Rows land in the IEC 61850 model, beside the GOOSE control blocks:

    <LD>/<LN>/<DO>          one row per report or read that carried the data
                            object: its attributes as fields (`stVal`, `mag_f`,
                            `q`, `t`), then `src`, `rcb`, `rpt_sqnum`, `reason`
    <LD>/LLN0/RP|BR/<rcb>   one row per report received

A row holds only what its PDU carried: a data-change report leaves the
attributes it did not include empty, nothing is filled from an earlier value.
A row sits where the IED says the change happened when its report carries the
data object's `t`, else where the report arrived (`Tree._changed_at`); `t`
stays a field either way.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from typing import Any

import zelos_sdk

from . import mms
from .capture import ConfigError
from .mms import Member, MmsError, Report, ServerConfig, Session

logger = logging.getLogger(__name__)

#: Inclusion reasons as one bitmask, the values other 61850 stacks use.
#: Reasons a value is new (data change, quality change, data update), or only repeated.
_CHANGE, _SNAPSHOT = 1 | 2 | 4, 8 | 16
#: An IED's `t` this close to where its report sits is taken as it is, ns: a report
#: leaves up to its block's buffer time after the change; a time zone error is hours.
_AGREES_NS = 10_000_000_000
#: A live change is not placed further before its arrival than this, ns: the clock
#: reading is stale then (the IED's clock stepped).
_LIVE_LAG_NS = 5_000_000_000
#: A clock reading is the least of the samples this recent, ns, so it follows a clock
#: that drifts or steps and forgets one odd report; and the most it keeps.
_READING_AGE_NS = 60_000_000_000
_READINGS = 256

REASON_BITS = {
    "data_change": 1,
    "quality_change": 2,
    "data_update": 4,
    "integrity": 8,
    "general_interrogation": 16,
    "application_trigger": 32,
}

_D = zelos_sdk.DataType
_TYPES = {
    "bool": _D.Boolean,
    "int": _D.Int64,
    "uint": _D.UInt64,
    "float32": _D.Float32,
    "float64": _D.Float64,
    "bits": _D.UInt32,  # Quality, Dbpos: the GOOSE decoder's type for them
    "bytes": _D.Binary,
    "str": _D.String,
    "time": _D.Int64,  # ns since the epoch, as the GOOSE `t`
    "time-quality": _D.UInt8,  # as sent, as the GOOSE `t_quality`
}
#: After a data object's attributes: where the row came from.
_PROVENANCE = (
    ("src", _D.String),  # report | read
    ("rcb", _D.String),
    ("rpt_sqnum", _D.UInt32),
    ("reason", _D.UInt8),
)
_RCB_FIELDS = (
    ("rptID", _D.String),
    ("sqNum", _D.UInt32),
    ("timeOfEntry", _D.Int64),
    ("entryID", _D.String),
    ("confRev", _D.UInt32),
    ("bufOvfl", _D.Boolean),
    ("sqnum_gap", _D.Boolean),
    ("datSet", _D.String),
    ("n_included", _D.UInt32),
    ("reasons", _D.UInt8),
)
#: Read once per connection when the server has them: who the device is.
_IDENTITY = ("LLN0.NamPlt[DC]", "LPHD1.PhyNam[DC]")
_STOP_JOIN_S = 5.0


def parse_servers(config: dict) -> list[ServerConfig]:
    """The config's `servers`, validated. Raises ConfigError naming the entry."""
    servers: list[ServerConfig] = []
    for i, entry in enumerate(config.get("servers") or [], 1):
        where = f"Server {i}"
        try:
            server = ServerConfig(
                host=str(entry.get("host") or ""),
                port=int(entry.get("port") or mms.DEFAULT_PORT),
                label=str(entry.get("name") or "").strip(),
                reports=[r.strip() for r in entry.get("reports") or [] if r.strip()],
                reads=[
                    (r.get("ref", ""), r.get("interval_s", 1.0)) for r in entry.get("reads") or []
                ],
                write_block_settings=bool(entry.get("write_block_settings")),
                skip_buffered=bool((config.get("advanced") or {}).get("skip_buffered_reports")),
            )
        except (MmsError, TypeError, ValueError) as exc:
            raise ConfigError(f"{where}: {exc}") from exc
        if not server.reports and not server.reads:
            raise ConfigError(
                f"{where} ({server.host}): nothing to acquire. Add a report control block or "
                "a read; the 'Browse Server' action lists what the server has."
            )
        if any(s.label == server.label for s in servers):
            raise ConfigError(f"{where}: a server named {server.label!r} is already configured.")
        servers.append(server)
    return servers


def _sample(readings: dict[str, deque[tuple[int, int]]], rcb: str, now: int, value: int) -> None:
    readings.setdefault(rcb, deque(maxlen=_READINGS)).append((now, value))


def _reading(readings: dict[str, deque[tuple[int, int]]], rcb: str, now: int) -> int | None:
    """The least recent sample of a block's clock against ours, or None without one."""
    samples = readings.get(rcb, ())
    while samples and now - samples[0][0] > _READING_AGE_NS:
        samples.popleft()
    return min((value for _, value in samples), default=None)


def _split(leaf: str) -> tuple[str, str]:
    """``LD/LN.DO.DA...`` as its event (``LD/LN/DO``) and field (``DA_...``)."""
    ld, _, rest = leaf.partition("/")
    ln, do, *attrs = rest.split(".")
    return f"{ld}/{ln}/{do}", "_".join(attrs) or "value"


class Tree:
    """The station's events on one trace source, shared by its servers."""

    def __init__(self, source: Any) -> None:
        self.source = source
        self._lock = threading.Lock()
        self._owners: dict[str, str] = {}  # logical device -> server label
        self._fields: dict[tuple[str, str], tuple[str, str]] = {}  # (leaf, fc) -> (event, field)
        self._times: set[tuple[str, str]] = set()  # (event, field): a (sub-)data object's `t`
        self._schemas: dict[str, tuple] = {}
        self._refused: set[tuple[str, str]] = set()  # (rcb, member) already warned about
        # rcb -> (when, our clock minus the IED's), ns: by TimeOfEntry, and by its data
        # objects' `t`; and rcb -> (event, field) -> the last `t` a row was placed by.
        self._ahead: dict[str, deque[tuple[int, int]]] = {}
        self._behind: dict[str, deque[tuple[int, int]]] = {}
        self._stamped: dict[str, dict[tuple[str, str], int]] = {}
        self._held: dict[str, list[Report]] = {}  # rcb -> replayed reports awaiting `_ahead`

    def register(self, label: str, members: Iterable[Member], rcbs: Iterable[str]) -> None:
        """Declare the data object events `members` fill and the `rcbs` events.

        A logical device belongs to the first server that brings it; a second
        server with the same name is refused, never merged.
        """
        events: dict[str, dict[str, Any]] = {}
        placed: dict[tuple[str, str], tuple[str, str]] = {}
        times: set[tuple[str, str]] = set()
        with self._lock:
            for member in members:
                ld = member.reference.partition("/")[0]
                if self._owners.setdefault(ld, label) != label:
                    raise MmsError(
                        f"Logical device {ld} is served by both {self._owners[ld]} and {label}. "
                        "Names must be unique in one station; remove one of the servers."
                    )
                for leaf, kind in member.leaves:
                    if (leaf, member.fc) in placed:  # a data set and a read may overlap
                        continue
                    event, field = _split(leaf)
                    fields = events.setdefault(event, {})
                    if field in fields or field in dict(_PROVENANCE):
                        field = f"{field}_{member.fc}"  # the same attribute under two FCs
                    fields[field] = _TYPES[kind]
                    placed[leaf, member.fc] = (event, field)
                    if kind == "time" and leaf.endswith(".t"):
                        times.add((event, field))
            self._fields.update(placed)
            self._times.update(times)
            for event, fields in events.items():
                self._declare(event, (*fields.items(), *_PROVENANCE))
            for rcb in rcbs:
                self._declare(rcb.replace("$", "/"), _RCB_FIELDS)

    def _declare(self, event: str, fields: tuple) -> None:
        known = self._schemas.get(event)
        if known is None:
            meta = [zelos_sdk.TraceEventFieldMetadata(name, dtype) for name, dtype in fields]
            self.source.add_event(event, meta)
            self._schemas[event] = fields
        elif known != fields:
            raise MmsError(
                f"{event} changed shape since the extension started (the IED's model or the "
                "data sets differ). Restart the extension to pick the new model up."
            )

    def log(self, time_ns: int, fc: str, values: mms.Values, extra: dict[str, Any]) -> int:
        """One row per data object among `values`; the rows written."""
        rows: dict[str, dict[str, Any]] = {}
        for leaf, value in values:
            event, field = self._fields[leaf, fc]
            if value is not None:
                rows.setdefault(event, {})[field] = value
        for event, row in rows.items():
            self.source.log_at(time_ns, event, {**row, **extra})
        return len(rows)

    def log_report(self, report: Report) -> int:
        """The report's row and its data objects' rows; the rows written.

        A replayed report goes where the IED recorded it. The IED's clock is read
        against ours on live reports, the least delayed one best, so an IED without
        time sync places it right too. One that arrives before that reading waits
        for it: the general interrogation that ends a replay gives it.
        """
        if report.time_ns and not report.replayed:
            _sample(self._ahead, report.rcb, report.rx_ns, report.rx_ns - report.time_ns)
        elif report.time_ns and _reading(self._ahead, report.rcb, report.rx_ns) is None:
            self._held.setdefault(report.rcb, []).append(report)
            return 0
        held = self._held.pop(report.rcb, ())
        return sum(self._write(r) for r in (*held, report))

    def settle(self, rcbs: Iterable[str]) -> int:
        """A connection to these blocks began or ended: the clock readings start
        over, as the IED may have restarted, and what still waited for one goes
        where it arrived. The rows written."""
        rows = 0
        for rcb in rcbs:
            self._ahead.pop(rcb, None)
            self._behind.pop(rcb, None)
            self._stamped.pop(rcb, None)
            rows += sum(self._write(r) for r in self._held.pop(rcb, ()))
        return rows

    def _placed(
        self,
        report: Report,
        at: int,
        reasons: dict[str, int],
        stamps: dict[str, tuple[int, bool, str]],
    ) -> dict[str, int]:
        """Where the rows go that a change's `t` places; the rest stay with the report.

        `t` as it is where the IED vouches for its clock and it agrees with the
        report's own place within ten seconds. Otherwise `t` read against our clock,
        the earliest reading that holds. By the entry: its time is its first
        change's, so each sits as long after the entry's place as its `t` is after
        the earliest in the report, up to ten seconds; all there is for a replayed
        report, and on a live one only where every member in it is a stamped status
        value, none refused: an IED may overwrite a measured value that changes
        again while its report waits, so its `t` is not the entry's; nor for a
        segment of a report sent in several, which need not hold the entry's first
        change; nor where its `t` are more than ten seconds apart, one of them not
        a change of this entry. Live also by the least delayed change of the block,
        this report's included.
        Either way changes sharing a report keep their order and spacing.
        A row without `t`, or one that repeats a value (integrity, general
        interrogation), stays with its report; so does one whose `t` is no newer
        than the last from the same attribute, from an IED that does not stamp
        every change. A `t` the IED flags ClockFailure never gets here.
        """
        last = self._stamped.setdefault(report.rcb, {})
        changed: dict[str, tuple[int, bool]] = {}
        for event, (t, clock_ok, field) in stamps.items():
            if not t or not reasons[event] & _CHANGE or reasons[event] & _SNAPSHOT:
                continue
            if (event, field) in last and t <= last[event, field]:
                continue
            last[event, field] = t
            changed[event] = (t, clock_ok)
        if not changed:
            return {}
        rx = report.rx_ns
        earliest = min(t for t, _ in changed.values())
        if report.replayed:
            ours = [at - earliest]
        else:
            for t, _ in changed.values():
                _sample(self._behind, report.rcb, rx, rx - t)
            ours = [_reading(self._behind, report.rcb, rx)]
            ahead = _reading(self._ahead, report.rcb, rx)
            stamped = all(e in changed for e, r in reasons.items() if r & _CHANGE)
            status = all(e.fc == "ST" and not e.error for e in report.entries)
            together = max(t for t, _ in changed.values()) - earliest <= _AGREES_NS
            whole = stamped and status and together and not report.segment
            if report.time_ns and ahead is not None and whole:
                ours.append(report.time_ns + ahead - earliest)
        lo, hi = (at, at + _AGREES_NS) if report.replayed else (rx - _LIVE_LAG_NS, rx)
        placed: dict[str, int] = {}
        for event, (t, clock_ok) in changed.items():
            if clock_ok and abs(at - t) <= _AGREES_NS:
                placed[event] = t
            elif (
                when := min((t + o for o in ours if lo <= t + o <= hi), default=None)
            ) is not None:
                placed[event] = min(when, rx)
        return placed

    def _write(self, report: Report) -> int:
        rows: dict[str, dict[str, Any]] = {}
        reasons: dict[str, int] = {}
        # event -> its data object's t, and clock_ok. A composed object (WYE, DEL, SEQ) is
        # one simultaneous measurement, its sub-objects stamped alike: the newest of theirs.
        stamps: dict[str, tuple[int, bool, str]] = {}  # with the field it came from
        for entry in report.entries:
            if entry.error:
                # The IED sent an access error in place of the value: say so once.
                if (key := (report.rcb, entry.reference)) not in self._refused:
                    self._refused.add(key)
                    logger.warning(
                        "%s: the IED reports %s as %s; it gets no rows.",
                        report.rcb,
                        entry.reference,
                        entry.error,
                    )
                continue
            reason = sum(REASON_BITS.get(r, 0) for r in entry.reasons)
            for leaf, value in entry.values:
                event, field = self._fields[leaf, entry.fc]
                if value is not None:
                    rows.setdefault(event, {})[field] = value
                    reasons[event] = reasons.get(event, 0) | reason
                    if (
                        (event, field) in self._times
                        and not entry.clock_failed  # recorded, places nothing
                        and (event not in stamps or value > stamps[event][0])
                    ):
                        stamps[event] = (value, entry.clock_ok, field)
        at = report.rx_ns
        ahead = _reading(self._ahead, report.rcb, report.rx_ns)
        if report.replayed and report.time_ns and ahead is not None:
            at = min(report.time_ns + ahead, at)
        extra: dict[str, Any] = {"src": "report", "rcb": report.rcb}
        if report.seq_num is not None:
            extra["rpt_sqnum"] = report.seq_num
        placed = self._placed(report, at, reasons, stamps)
        for event, row in rows.items():
            self.source.log_at(
                placed.get(event, at), event, {**row, **extra, "reason": reasons[event]}
            )
        block = {
            "rptID": report.rpt_id,
            "sqNum": report.seq_num,
            "timeOfEntry": report.time_ns,
            "entryID": report.entry_id.hex() if report.entry_id is not None else None,
            "confRev": report.conf_rev,
            "bufOvfl": report.buf_ovfl,
            "sqnum_gap": report.sqnum_gap,
            "datSet": report.data_set,
            "n_included": len(report.entries),
            "reasons": sum(
                REASON_BITS.get(r, 0) for r in {r for e in report.entries for r in e.reasons}
            ),
        }
        self.source.log_at(
            at,
            report.rcb.replace("$", "/"),
            {k: v for k, v in block.items() if v is not None},
        )
        return len(rows) + 1


class MmsStation:
    """One server's acquisition thread: reports and polled reads into a `Tree`."""

    def __init__(
        self,
        config: ServerConfig,
        tree: Tree,
        *,
        on_fatal: Callable[[], None] | None = None,
        **loop: Any,
    ) -> None:
        self.config = config
        self.tree = tree
        self.fatal: MmsError | None = None
        self._on_fatal = on_fatal
        self._loop = loop  # backoff, timeout, heartbeat overrides
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._state = "stopped"
        self._blocks: list[str] = []
        self._counts = dict.fromkeys(
            ("connects", "reports", "reads", "rows", "sqnum_gaps", "buffer_overflows"), 0
        )
        self._last_error = ""
        self._last_rx = 0.0

    @property
    def name(self) -> str:
        return self.config.label

    def start(self) -> None:
        self._state = "connecting"
        self._thread = threading.Thread(target=self._run, name=f"mms-{self.name}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(_STOP_JOIN_S)
            if self._thread.is_alive():
                logger.warning("%s: MMS thread still closing after %gs", self.name, _STOP_JOIN_S)
        if self.fatal is None:
            self._state = "stopped"

    def status(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.config.host,
            "port": self.config.port,
            "state": self._state,
            "report_blocks": list(self._blocks),
            **self._counts,
            "last_rx_age_s": round(time.monotonic() - self._last_rx, 3) if self._last_rx else None,
            "last_error": self._last_error,
        }

    # --- the acquisition thread -------------------------------------------------

    def _run(self) -> None:
        try:
            mms.run_with_reconnect(
                self.config,
                self._on_report,
                self._stop,
                on_connect=self._on_connect,
                on_read=self._on_read,
                on_lost=self._on_lost,
                **self._loop,
            )
        except MmsError as exc:
            self._fail(exc)
        except Exception as exc:  # a bug must stop the extension legibly, not a silent thread
            logger.exception("%s: MMS acquisition failed", self.name)
            self._fail(MmsError(f"{self.name}: MMS acquisition failed: {exc}"))
        finally:
            self._counts["rows"] += self.tree.settle(self._blocks)

    def _fail(self, exc: MmsError) -> None:
        self.fatal, self._state, self._last_error = exc, "failed", str(exc)
        if self._on_fatal is not None:
            self._on_fatal()

    def _on_connect(self, session: Session) -> None:
        blocks = session.blocks
        polled = [session.member(ref) for ref, _ in self.config.reads]
        lds = {m.reference.partition("/")[0] for ms in (*blocks.values(), polled) for m in ms}
        identity = [
            found
            for ld in sorted(lds)
            for ref in _IDENTITY
            if (found := _identity(session, f"{ld}/{ref}"))
        ]
        members = [m for ms in blocks.values() for m in ms] + polled + [m for m, _ in identity]
        self.tree.register(self.name, members, blocks)
        self._counts["rows"] += self.tree.settle(blocks)
        now = time.time_ns()
        for member, values in identity:
            self._counts["rows"] += self.tree.log(now, member.fc, values, {"src": "read"})
        self._blocks = list(blocks)
        self._counts["connects"] += 1
        self._state, self._last_error = "connected", ""
        logger.info(
            "%s: acquiring %d report block%s, %d read%s",
            self.name,
            len(blocks),
            "s"[: len(blocks) != 1],
            len(polled),
            "s"[: len(polled) != 1],
        )

    def _on_report(self, report: Report) -> None:
        self._counts["reports"] += 1
        self._counts["sqnum_gaps"] += bool(report.sqnum_gap)
        self._counts["buffer_overflows"] += bool(report.buf_ovfl)
        self._counts["rows"] += self.tree.log_report(report)
        self._last_rx = time.monotonic()

    def _on_read(self, member: Member, values: mms.Values, rx_ns: int) -> None:
        self._counts["reads"] += 1
        self._counts["rows"] += self.tree.log(rx_ns, member.fc, values, {"src": "read"})
        self._last_rx = time.monotonic()

    def _on_lost(self, error: MmsError) -> None:
        self._state, self._last_error = "reconnecting", str(error)


def _identity(session: Session, ref: str) -> tuple[Member, mms.Values] | None:
    """`ref` read once, or None when the server has no such object."""
    try:
        return session.read_values(ref)
    except MmsError as exc:
        if exc.retry:
            raise
        return None
