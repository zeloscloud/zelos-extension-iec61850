"""The one seam onto open61850's MMS client.

Association, discovery, reads, data sets and report control blocks for one
IEC 61850 server, plus a reconnecting report loop. Nothing else in the
extension imports `open61850`: values leave as plain Python, references as
``(reference, fc)`` pairs such as ``("IED1LD0/MMXU1.TotW.mag.f", "MX")``, and
failures as :class:`MmsError`.

open61850 delivers reports on its receive thread. `Session` decodes them there
and hands them over a queue, so consumers run on their own thread. The queue is
unbounded: blocking the receive thread would also stall the responses a
consumer may be waiting on, and reports are event-rate traffic.
"""

from __future__ import annotations

import ipaddress
import logging
import queue
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from open61850.data import (
    ArrayData,
    BitStringData,
    BoolData,
    IntData,
    OctetStringData,
    StructureData,
    TimestampData,
    UIntData,
)
from open61850.mms import (
    AssociationError,
    DataAccessError,
    InformationReport,
    MmsClient,
    MmsConnectionError,
    MmsTimeout,
    ObjectName,
    OptFlds,
    ReasonCode,
    Reference,
    ServerModel,
    ServiceError,
    TrgOps,
    decode_report,
    is_report,
)
from open61850.mms import MmsError as _LibError
from open61850.mms import Report as _LibReport
from open61850.mms import discover as _discover
from open61850.mms import rcb as _rcb
from open61850.mms.types import ArrayType, MmsType, PrimitiveType, StructureType

logger = logging.getLogger(__name__)

DEFAULT_PORT = 102
#: Connect and per-request timeout, seconds.
DEFAULT_TIMEOUT_S = 5.0
#: Integrity report period, seconds; open61850's own default.
INTEGRITY_PERIOD_S = 2.0
#: How often `run_with_reconnect` reads back its blocks' RptEna, seconds.
HEARTBEAT_S = 5.0
#: Report queue poll: the latency of a stop or a lost connection being noticed.
POLL_S = 0.2
#: A buffered block's reports count as what it buffered until its general interrogation,
#: or this long after it was enabled, seconds: an IED may send none.
REPLAY_S = 30.0
#: Per-request bound on the release writes in `Session.close`.
RELEASE_TIMEOUT_S = 1.0

TRG_OPS = TrgOps(data_change=True, quality_change=True, integrity=True, general_interrogation=True)
OPT_FLDS = OptFlds(
    sequence_number=True,
    report_time_stamp=True,
    reason_for_inclusion=True,
    data_set_name=True,
    buffer_overflow=True,
    entry_id=True,
    conf_revision=True,
)

#: The order open61850 writes a block's attributes when enabling it.
_WRITE_ORDER = ("ResvTms", "Resv", "IntgPd", "BufTm", "TrgOps", "OptFlds", "PurgeBuf", "EntryID")
_WRITE_ORDER += ("RptEna", "GI")

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_T = TypeVar("_T")

#: ``(reference, fc)``: ``("IED1LD0/MMXU1.TotW.mag.f", "MX")``.
Ref = tuple[str, str]
#: ``(leaf reference, value)`` pairs of one member, in the member's leaf order.
Values = tuple[tuple[str, Any], ...]

# MMS primitive -> leaf kind; a float's width and a bit-string's length refine it.
_KINDS = {
    "boolean": "bool",
    "integer": "int",
    "unsigned": "uint",
    "bcd": "uint",
    "octet-string": "bytes",
    "visible-string": "str",
    "mms-string": "str",
    "utc-time": "time",
    "binary-time": "time",
}


class MmsError(RuntimeError):
    """An MMS operation failed; the message says what to check.

    `retry` marks a failure a reconnect may cure (link down, timeout, a block
    held by another association) as opposed to a configuration error.
    """

    def __init__(self, message: str, *, retry: bool = False) -> None:
        super().__init__(message)
        self.retry = retry


@dataclass
class ServerConfig:
    """One IEC 61850 server. Validated on construction."""

    host: str
    port: int = DEFAULT_PORT
    label: str = ""  # defaults to the host, dots as underscores
    reports: list[str] = field(default_factory=list)  # LD/LLN0$BR$name or LD/LLN0.name
    reads: list[tuple[str, float]] = field(default_factory=list)  # (reference, interval s)
    integrity_period: float = INTEGRITY_PERIOD_S  # seconds, 0 for none; unbuffered blocks only
    #: Write this client's trigger options, report options and `integrity_period` to each
    #: block, and the IED's own back on close. Off: blocks are enabled as the IED holds them.
    write_block_settings: bool = False
    #: On start, enable each buffered block after the newest entry it holds.
    skip_buffered: bool = False

    def __post_init__(self) -> None:
        self.host = self.host.strip()
        if not self.host:
            raise MmsError("An MMS server needs a 'host'.")
        self.label = self.label or self.host.replace(".", "_")
        for ref in self.reports:
            _rcb_names(ref)
        self.reads = [(ref, float(interval)) for ref, interval in self.reads]
        for ref, interval in self.reads:
            _parse(ref)
            if interval <= 0:
                raise MmsError(f"Read interval for {ref} must be positive, got {interval:g}.")
        if self.integrity_period < 0:
            raise MmsError(f"integrity_period must be 0 or more, got {self.integrity_period:g}.")


@dataclass(frozen=True)
class Member:
    """A data set member or a read target with its leaves, typed by the server.

    A leaf is ``(reference, kind)``: the member's own reference when it is a
    data attribute, ``<member>.<component>...`` (array elements by index) when
    it is a structure. Kinds: bool, int, uint, float32, float64, bits (a
    bit-string of up to 32 bits, as its integer), bytes, str, time (ns).
    """

    reference: str
    fc: str
    leaves: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ReportEntry:
    """One data set member in a report."""

    reference: str
    fc: str
    value: Any  # plain Python; None when the server sent an access error
    reasons: tuple[str, ...]  # ReasonCode fields set: data_change, integrity, ...
    error: str | None = None
    values: Values = ()  # the member's leaves; empty on an access error
    clock_ok: bool = False  # it carries time stamps, none flagged unsynchronized or failed
    clock_failed: bool = False  # one is flagged ClockFailure: its value is to be ignored


@dataclass(frozen=True)
class Report:
    """One decoded report. Optional fields are None when OptFlds leaves them out."""

    rcb: str  # LD/LLN0$BR$name
    rpt_id: str
    rx_ns: int  # when it arrived, ns since the epoch
    seq_num: int | None
    time_ns: int | None  # TimeOfEntry
    data_set: str | None
    conf_rev: int | None
    buf_ovfl: bool | None
    entry_id: bytes | None
    entries: tuple[ReportEntry, ...]
    replayed: bool = False  # buffered before the block was enabled: `time_ns` is when it happened
    sqnum_gap: bool | None = (
        None  # `seq_num` skipped a value since the last report; None without it
    )
    buf_tm_ns: int = 0  # the block's buffer time: how long a change may have waited to be sent


@dataclass(frozen=True)
class _Block:
    """An enabled RCB and its data set, for naming report entries."""

    name: ObjectName
    members: tuple[Member, ...]
    types: tuple[MmsType, ...]
    #: Attributes this client changed, as the IED had them: written back on close.
    changed: dict[str, Any] = field(default_factory=dict)
    assigned: bool = False  # reserved by the IED's configuration: ResvTms is not ours to write
    buf_tm_ns: int = 0  # BufTm as the IED holds it

    @property
    def text(self) -> str:
        return f"{self.name.domain}/{self.name.item}"

    def convert(
        self, report: _LibReport, rx_ns: int, replayed: bool = False, gap: bool | None = None
    ) -> Report:
        entries = []
        for e in report.entries:
            # OptFlds data-reference is off: the inclusion index is the data set position.
            member = self.members[e.index]
            error = str(e.value) if isinstance(e.value, DataAccessError) else None
            value = None if error else _plain(e.value)
            values = () if error else _values(member, self.types[e.index], e.value)
            reasons, clock_ok = _reasons(e.reason), not error and _clock_ok(e.value)
            failed = not error and _clock_failed(e.value)
            entries.append(
                ReportEntry(
                    member.reference, member.fc, value, reasons, error, values, clock_ok, failed
                )
            )
        return Report(
            rcb=self.text,
            rpt_id=report.rpt_id,
            rx_ns=rx_ns,
            seq_num=report.seq_num,
            time_ns=_ns(report.time_of_entry) if report.time_of_entry else None,
            data_set=report.data_set,
            conf_rev=report.conf_rev,
            buf_ovfl=report.buf_ovfl,
            entry_id=report.entry_id,
            entries=tuple(entries),
            replayed=replayed,
            sqnum_gap=gap,
            buf_tm_ns=self.buf_tm_ns,
        )


class Session:
    """One association with one server, driven from one thread."""

    def __init__(self, config: ServerConfig, *, timeout: float = DEFAULT_TIMEOUT_S) -> None:
        self.config = config
        self.timeout = timeout
        self._client: MmsClient | None = None
        self._model = ServerModel()  # logical devices discovered so far, for FC lookup
        # By RptID. The receive thread reads it, so a block goes in before it is enabled.
        self._blocks: dict[str, _Block] = {}
        # Buffered blocks' RptIDs whose reports are still what they buffered: until their
        # GI arrives, or the monotonic time here passes.
        self._replaying: dict[str, float] = {}
        self._seq: dict[str, int] = {}  # RptID -> the last sqNum since its block was enabled
        self._shared: set[tuple[str, str]] = set()  # block pairs already said to overlap
        self._queue: queue.Queue[Report] = queue.Queue()
        self._types: dict[Ref, tuple[Member, MmsType]] = {}

    def __enter__(self) -> Session:
        self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def _where(self) -> str:
        return f"{self.config.label} ({self.config.host}:{self.config.port})"

    def connect(self) -> None:
        """Open TCP, COTP and the MMS association; blocks up to `timeout`."""
        if self._client is not None:
            return
        c = self.config
        try:
            self._client = MmsClient.connect(
                c.host, c.port, timeout=self.timeout, on_information_report=self._on_message
            )
        except (_LibError, OSError) as exc:
            raise self._error(exc, "connecting") from exc
        logger.info("%s: connected", self._where)

    def discover(self) -> dict[str, list[Ref]]:
        """Every logical device with its data attribute references, in server order."""
        model = self._call("discovering the data model", _discover)
        self._model = model
        return {
            ld: [_ref(r) for node in device.logical_nodes.values() for r in node.references()]
            for ld, device in model.logical_devices.items()
        }

    def read(self, ref: str) -> tuple[Any, str]:
        """One value as plain Python, with the FC read. A `ref` without FC
        (``LD/LN.DO.DA``) has it looked up in its logical device's model."""
        reference = self._resolve(ref)
        data = self._call(f"reading {ref}", lambda c: c.read(reference))
        return _plain(data), reference.fc or ""

    def member(self, ref: str) -> Member:
        """`ref` with its leaves, from the server's type for it (one request, kept)."""
        return self._typed(_ref(self._resolve(ref)))[0]

    def read_values(self, ref: str) -> tuple[Member, Values]:
        """One read of `ref`, a data object or attribute, as its leaves."""
        member, mms_type = self._typed(_ref(self._resolve(ref)))
        name = f"{member.reference}[{member.fc}]"
        data = self._call(f"reading {ref}", lambda c: c.read(name))
        try:
            return member, _values(member, mms_type, data)
        except ValueError as exc:
            raise MmsError(f"{self._where}: {ref} does not match its type: {exc}.") from None

    @property
    def blocks(self) -> dict[str, tuple[Member, ...]]:
        """Every enabled block's data set members, by the block's MMS reference."""
        return {b.text: b.members for b in self._blocks.values()}

    def dataset_members(self, ref: str) -> list[Ref]:
        """A data set's members in order; `ref` is ``LD/LLN0.name`` or ``LD/LLN0$name``."""
        return self._call(
            f"reading data set {ref}", lambda c: [_ref(n) for n in c.get_data_set_members(ref)]
        )

    def enable_reports(
        self,
        refs: Iterable[str],
        *,
        integrity_period: float = INTEGRITY_PERIOD_S,
        resume: dict[str, bytes] | None = None,
        originals: dict[str, dict[str, Any]] | None = None,
        write: bool = False,
        noted: set[tuple[str, str]] | None = None,
        skip: bool = False,
    ) -> list[str]:
        """Reserve and enable report control blocks; their MMS references, in order.

        Each block is enabled as the IED holds it: its reports are what the IED's
        own settings make them, and a buffered block keeps what it buffered before
        this client came. A GI is asked for where the block's triggers have one, so
        the first report carries every member. Blocks enabled before a failure
        stay enabled until `close()`.

        A buffered block sends what it buffered before the GI, marked `replayed`.
        `resume` maps its reference to the last EntryID received from it: the IED
        then sends only what it buffered since. An IED that no longer holds that
        entry sends all it holds.

        `skip` starts a buffered block not yet in `resume` after the newest entry
        it holds, read from the block: its reports start at now, and the IED keeps
        its entries. The block then goes in `resume` as started, all zeros.

        `write` sets this client's own instead: data change, quality change,
        general interrogation and, on an unbuffered block, integrity every
        `integrity_period` seconds (0 for none), with the report options the rows
        need; a buffered block gets no integrity period. They are written
        only where they differ, which empties a buffered block, and `close()`
        writes the IED's own values back. `originals` carries those values across
        sessions, so a block re-enabled after a lost connection is still restored
        to what it first held. `noted` likewise carries which blocks were already
        said to report the same data.
        """
        originals = {} if originals is None else originals
        resume = {} if resume is None else resume
        self._shared = self._shared if noted is None else noted
        enabled = [
            self._enable(ref, integrity_period, resume, originals, write, skip) for ref in refs
        ]
        self._warn_shared()
        return enabled

    def _warn_shared(self) -> None:
        """Say once which data two enabled blocks both report: one change, a row from each."""
        blocks = list(self._blocks.values())
        for i, a in enumerate(blocks):
            for b in blocks[i + 1 :]:
                shared = sorted({m.reference for m in a.members} & {m.reference for m in b.members})
                if shared and (pair := (a.text, b.text)) not in self._shared:
                    self._shared.add(pair)
                    logger.info(
                        "%s: %s and %s both report %s%s. Each sends its own report of a change, "
                        "so those data objects get a row from each; the 'rcb' field says which.",
                        self._where,
                        a.text,
                        b.text,
                        shared[0],
                        f" and {len(shared) - 1} more" if len(shared) > 1 else "",
                    )

    def reports(self, stop: threading.Event | None = None) -> Iterator[Report]:
        """Reports in arrival order, on the calling thread, until `stop` is set
        or the session closes. Raises MmsError when the connection is lost."""
        while self._client is not None and not (stop is not None and stop.is_set()):
            report = self._next(POLL_S)
            if report is not None:
                yield report

    def close(self, *, restore: bool = True) -> None:
        """Disable and release the blocks this session enabled, then drop the
        association. Best effort and bounded: each release write waits at most
        `RELEASE_TIMEOUT_S`, and a dead link stops them (the server frees a lost
        client's blocks itself). `restore` writes back the settings `enable_reports`
        changed; off when the blocks are about to be enabled again."""
        client, self._client = self._client, None
        if client is None:
            return
        blocks, self._blocks = list(self._blocks.values()), {}
        client.request_timeout = min(client.request_timeout, RELEASE_TIMEOUT_S)
        for block in blocks:
            if not client.is_connected:
                break
            try:
                if restore:
                    self._restore(client, block.name, block.changed)
                if block.assigned:
                    client.write(_attribute(block.name, "RptEna"), BoolData(False))
                else:
                    _rcb.disable(client, block.name)
            except (MmsConnectionError, MmsTimeout, OSError) as exc:
                logger.info("%s: %s not released: %s", self._where, block.text, exc)
                break
            except _LibError as exc:
                logger.warning("%s: %s not released: %s", self._where, block.text, exc)
        client.close()
        logger.info("%s: closed", self._where)

    # --- internals --------------------------------------------------------------

    def _restore(
        self,
        client: MmsClient,
        name: ObjectName,
        changed: dict[str, Any],
        only: Iterable[str] | None = None,
    ) -> None:
        """Write back what `_enable` changed (`only` some of it), the block disabled
        first. What is written back leaves `changed`: what stays is still owed."""
        attributes = [a for a in changed if only is None or a in only]
        if not attributes:
            return
        client.write(_attribute(name, "RptEna"), BoolData(False))
        for attribute in attributes:
            try:
                client.write(_attribute(name, attribute), changed[attribute])
                del changed[attribute]
            except DataAccessError as exc:
                logger.warning(
                    "%s: %s/%s$%s not restored: %s",
                    self._where,
                    name.domain,
                    name.item,
                    attribute,
                    exc,
                )

    def restore(self, originals: dict[str, dict[str, Any]]) -> None:
        """Write back what earlier sessions changed and never restored: a block
        they enabled that this one did not, or a stop between two connections."""
        assert self._client is not None
        for text, changed in originals.items():
            domain, _, item = text.partition("/")
            name = ObjectName(item, domain)
            if not changed:
                continue
            try:
                # Another client's by now: disabling it would stop that client's reports.
                why = self._held(_rcb.read_status(self._client, name))
                if why is None:
                    self._restore(self._client, name, changed)
            except _LibError as exc:
                why = str(exc)
            if why:
                logger.warning("%s: %s keeps this client's settings: %s", self._where, text, why)

    def _held(self, status: _rcb.RcbStatus) -> str | None:
        """Why the block is not this client's to write to; None when it may be taken."""
        assert self._client is not None
        local = self._client.local_address
        if status.reserved_by_configuration and not status.rpt_ena:
            owner = _owner(status.owner)
            if owner is None or owner == local:
                return None  # ours, or the IED does not say whose: its answer decides
            return f"assigned by the IED's configuration to {owner}"
        if status.free or status.available_to(local):
            return None
        return f"in use ({status.describe()})"

    def _enable(
        self,
        ref: str,
        integrity_period: float,
        resume: dict[str, bytes],
        originals: dict[str, dict[str, Any]],
        write: bool,
        skip: bool,
    ) -> str:
        found = []
        for name in _rcb_names(ref):
            status = self._call(f"reading {ref}", lambda c, n=name: _rcb.read_status(c, n))
            if status.rpt_ena is not None:  # an absent block reads as all-None, not an error
                found.append(status)
        if not found:
            raise MmsError(
                f"{self._where}: no report control block {ref}. Instances are often "
                "numbered (urcbMeas01); discover() lists the logical nodes."
            )
        if len(found) > 1:
            raise MmsError(
                f"{self._where}: {ref} names both a BRCB and a URCB. "
                "Write LD/LLN0$BR$name or LD/LLN0$RP$name."
            )
        status = found[0]
        block_name = status.rcb
        text = f"{block_name.domain}/{block_name.item}"
        assigned = bool(status.reserved_by_configuration and not status.rpt_ena)
        if why := self._held(status):
            raise MmsError(
                f"{self._where}: {text} is {why}. Free it on the IED or use another "
                "instance of the block.",
                retry=not assigned,  # an assignment does not lapse
            )
        if not status.dat_set:
            raise MmsError(f"{self._where}: {text} has no data set (DatSet is empty).")
        if assigned and write:
            # Unreserved, a settings write could empty a buffer another client relies on.
            write = False
            logger.info(
                "%s: %s is reserved by the IED's configuration: enabled as the IED holds it, "
                "its settings are not written.",
                self._where,
                text,
            )
        typed = [self._typed(m) for m in self.dataset_members(_dat_set(status))]
        members = tuple(m for m, _ in typed)
        rpt_id = status.rpt_id or text  # 8-1: an empty RptID reports as the block's reference
        if (other := self._blocks.get(rpt_id)) is not None:
            raise MmsError(
                f"{self._where}: {text} and {other.text} share RptID {rpt_id!r}, so their "
                "reports cannot be told apart. Enable one of them."
            )
        # None on a buffered block: the IED buffers its snapshots too while this client
        # is away, and they would take the room of the changes.
        intg_pd_ms = 0 if "$BR$" in block_name.item else round(integrity_period * 1000)
        # A disabled block's EntryID is its newest entry; all zeros, an empty buffer.
        fresh = skip and "$BR$" in block_name.item and text not in resume
        attributes = ("TrgOps", "OptFlds", "IntgPd", "BufTm", *(("EntryID",) if fresh else ()))
        trg, opt, intg, buf, *newest = self._call(
            f"reading {text}",
            lambda c: c.read_many([_attribute(block_name, a) for a in attributes]),
        )
        # An attribute already as wanted is not written: a write may purge a BRCB's buffer.
        same_trg = isinstance(trg, BitStringData) and TrgOps.from_bitstring(trg) == TRG_OPS
        same_opt = isinstance(opt, BitStringData) and OptFlds.from_bitstring(opt) == OPT_FLDS
        same_intg = isinstance(intg, IntData | UIntData) and intg.value == intg_pd_ms
        # A GI is asked for where the block's triggers have one; its reports show it as one
        # where their options carry the reason.
        gi = marked = True
        if not write:
            same_trg = same_opt = same_intg = True
            gi = isinstance(trg, BitStringData) and TrgOps.from_bitstring(trg).general_interrogation
            marked = (
                isinstance(opt, BitStringData) and OptFlds.from_bitstring(opt).reason_for_inclusion
            )
        settings = _rcb.RcbSettings(
            trg_ops=None if same_trg else TRG_OPS,
            opt_flds=None if same_opt else OPT_FLDS,
            intg_pd_ms=None if same_intg else intg_pd_ms,
            general_interrogation=gi,
        )
        # The first values seen are the IED's own; later sessions find this client's.
        changed = originals.setdefault(text, {})
        for attribute, value, same in (
            ("IntgPd", intg, same_intg),
            ("TrgOps", trg, same_trg),
            ("OptFlds", opt, same_opt),
        ):
            if not same and isinstance(value, BitStringData | IntData | UIntData):
                changed.setdefault(attribute, value)
        if assigned:
            settings = replace(settings, resv_tms=None)  # refused on such a block
        buf_tm_ns = buf.value * 1_000_000 if isinstance(buf, IntData | UIntData) else 0
        self._blocks[rpt_id] = _Block(
            block_name, members, tuple(t for _, t in typed), changed, assigned, buf_tm_ns
        )
        after = resume.get(text)
        if fresh and isinstance(newest[0], OctetStringData):
            after = newest[0].value

        def enable(client: MmsClient) -> None:
            self._seq.pop(rpt_id, None)  # sqNum starts over
            if "$BR$" in block_name.item and gi and marked:
                # What the block buffered comes first, resumed or not, then the GI.
                self._replaying[rpt_id] = time.monotonic() + REPLAY_S
            if after and any(after):  # all zeros would ask for every entry held
                try:
                    _rcb.enable(client, block_name, replace(settings, entry_id=after))
                    if fresh:
                        logger.info(
                            "%s: %s starts after its newest entry %s.",
                            self._where,
                            text,
                            after.hex(),
                        )
                    return
                except _rcb.RcbError as exc:
                    if exc.attribute != "EntryID":
                        raise
                    if fresh:
                        logger.info(
                            "%s: %s refused its newest entry %s: enabled as it is, so what "
                            "it buffered may follow.",
                            self._where,
                            text,
                            after.hex(),
                        )
                    else:
                        logger.warning(
                            "%s: %s no longer holds entry %s; changes older than its buffer "
                            "are lost.",
                            self._where,
                            text,
                            after.hex(),
                        )
            _rcb.enable(client, block_name, settings)

        try:
            self._call(f"enabling {text}", enable)
        except MmsError as exc:
            # A partial reservation lapses with the association (a BRCB after ResvTms).
            block = self._blocks.pop(rpt_id)
            cause = exc.__cause__
            refused = isinstance(cause, _rcb.RcbError) and (assigned or not exc.retry)
            if refused and self._client is not None:
                # The IED refused one write for good: undo the ones made before it.
                done = _WRITE_ORDER[: _WRITE_ORDER.index(cause.attribute)]
                try:
                    self._restore(self._client, block.name, block.changed, done)
                except (_LibError, OSError) as failed:
                    logger.info("%s: %s not restored: %s", self._where, text, failed)
            self._replaying.pop(rpt_id, None)
            if refused and assigned:
                # No retry: each one would write to a block assigned to another client.
                raise MmsError(
                    f"{self._where}: {text} is assigned by the IED's configuration and the IED "
                    f"refused this client ({cause}). Use the instance assigned to this machine."
                ) from cause
            raise
        logger.info(
            "%s: enabled %s (RptID %s, %d members)", self._where, text, rpt_id, len(members)
        )
        if fresh:
            # Started: a reconnect resumes from the reports' EntryID, or enables as it is.
            resume.setdefault(text, bytes(8))
        if not write:
            held = TrgOps.from_bitstring(trg) if isinstance(trg, BitStringData) else None
            if held and not (
                held.data_change or held.quality_change or held.data_update or held.integrity
            ):
                logger.warning(
                    "%s: %s has no change or integrity trigger set on the IED, so it will "
                    "send no reports. Set its triggers on the IED, or turn on "
                    "'write_block_settings' to have the extension set its own.",
                    self._where,
                    text,
                )
            options = OptFlds.from_bitstring(opt) if isinstance(opt, BitStringData) else None
            if (
                "$BR$" in block_name.item
                and options
                and not (
                    options.entry_id and options.report_time_stamp and options.reason_for_inclusion
                )
            ):
                logger.info(
                    "%s: %s is configured without entryID, report time stamp or reason for "
                    "inclusion in its reports: what it buffers is not resumed after a lost "
                    "connection, or not placed in time.",
                    self._where,
                    text,
                )
            if held and held.general_interrogation is False:
                logger.info(
                    "%s: %s has no general-interrogation trigger: its values appear as "
                    "they change%s.",
                    self._where,
                    text,
                    ", and what it buffered before it was enabled is placed where its reports "
                    "arrive, not where it happened"
                    if "$BR$" in block_name.item
                    else "",
                )
        return text

    def _typed(self, ref: Ref) -> tuple[Member, MmsType]:
        if ref not in self._types:
            reference, fc = ref
            name = f"{reference}[{fc}]"
            mms_type = self._call(f"reading the type of {name}", lambda c: c.get_type(name))
            leaves = tuple(
                (
                    ".".join((reference, *path)) + ("_quality" if kind == "time-quality" else ""),
                    kind,
                )
                for path, kind in _leaves(mms_type)
            )
            self._types[ref] = Member(reference, fc, leaves), mms_type
        return self._types[ref]

    def _resolve(self, ref: str) -> Reference:
        """`ref` with its FC, looked up in the model when it has none."""
        parsed = _parse(ref)
        if parsed.fc is not None:
            return parsed
        if parsed.ld not in self._model.logical_devices:
            found = self._call(f"discovering {parsed.ld}", lambda c: _discover(c, [parsed.ld]))
            self._model.logical_devices.update(found.logical_devices)
        try:
            return self._model.resolve(parsed)
        except KeyError:
            raise MmsError(
                f"{self._where}: no {ref} in the server's model; discover() lists the references."
            ) from None
        except ValueError as exc:  # under several FCs
            raise MmsError(f"{self._where}: {exc}. Name one, as {ref}[ST].") from None

    def _on_message(self, message: InformationReport) -> None:
        # open61850's receive thread. Never raise: an exception here ends that
        # thread without closing the client, which then reads as connected.
        try:
            if not is_report(message):
                return
            report = decode_report(message)
            block = self._blocks.get(report.rpt_id)
            if block is None:
                logger.debug("%s: report for unknown RptID %r", self._where, report.rpt_id)
                return
            until = self._replaying.get(report.rpt_id)
            replayed = until is not None
            if replayed and any(
                e.reason and e.reason.general_interrogation for e in report.entries
            ):
                self._replaying.pop(report.rpt_id, None)  # the GI follows what was buffered
                replayed = False
            elif replayed and time.monotonic() >= until:
                self._replaying.pop(report.rpt_id, None)
                replayed = False
                logger.info(
                    "%s: %s sent no general interrogation within %gs of being enabled: "
                    "its reports are live from here.",
                    self._where,
                    block.text,
                    REPLAY_S,
                )
            gap = None
            if report.seq_num is not None:
                last, self._seq[report.rpt_id] = self._seq.get(report.rpt_id), report.seq_num
                width = 65536 if "$BR$" in block.name.item else 256
                # A segmented report repeats its sqNum.
                gap = last is not None and report.seq_num != (last + 1) % width
                gap = gap and not (report.seq_num == last and bool(report.sub_seq_num))
                if gap:
                    logger.warning(
                        "%s: %s sqNum went from %d to %d: reports were missed.",
                        self._where,
                        block.text,
                        last,
                        report.seq_num,
                    )
            if report.buf_ovfl:
                logger.warning(
                    "%s: %s says its buffer overflowed: changes before this report are lost.",
                    self._where,
                    block.text,
                )
            self._queue.put(block.convert(report, time.time_ns(), replayed, gap))
        except Exception:
            logger.exception("%s: dropped a report that does not decode", self._where)

    def _next(self, timeout: float) -> Report | None:
        """The next report, or None after `timeout`. Raises MmsError once the
        connection has ended and every report it carried has been taken."""
        try:
            return self._queue.get(timeout=timeout) if timeout > 0 else self._queue.get_nowait()
        except queue.Empty:
            pass
        client = self._client
        if client is None:
            raise MmsError(f"{self._where}: session closed.")
        if client.is_connected:
            return None
        try:
            return self._queue.get_nowait()  # queued before the close was seen
        except queue.Empty:
            raise MmsError(
                f"{self._where}: connection lost ({client.wait_closed(0)}).", retry=True
            ) from None

    def _check(self) -> None:
        """Read back every enabled block's RptEna. open61850 sets no TCP keepalive,
        so a server gone without closing (power cut, cable) only shows as a
        request timing out; a block found disabled counts as lost too."""
        blocks = list(self._blocks.values())
        if not blocks:
            return
        names = [ObjectName(f"{b.name.item}$RptEna", b.name.domain) for b in blocks]
        values = self._call("checking report control blocks", lambda c: c.read_many(names))
        for block, value in zip(blocks, values, strict=True):
            if value != BoolData(True):
                raise MmsError(f"{self._where}: {block.text} is no longer enabled.", retry=True)

    def _call(self, doing: str, fn: Callable[[MmsClient], _T]) -> _T:
        if self._client is None:
            raise MmsError(f"{self._where}: not connected ({doing}).")
        try:
            return fn(self._client)
        except (_LibError, OSError, ValueError) as exc:
            raise self._error(exc, doing) from exc

    def _error(self, exc: BaseException, doing: str) -> MmsError:
        where = self._where
        if isinstance(exc, AssociationError):
            return MmsError(
                f"{where} refused the MMS association: {exc}. Check that it is an IEC 61850 "
                "server with a client connection free.",
                retry=True,
            )
        if isinstance(exc, MmsTimeout):
            return MmsError(
                f"{where}: no answer {doing} within {self.timeout:g}s. Check that the IED "
                "is up and reachable from this machine.",
                retry=True,
            )
        if isinstance(exc, MmsConnectionError | OSError):
            return MmsError(
                f"{where}: {doing}: {exc}. Check that the IED is up and reachable from this "
                f"machine, MMS is enabled on it, and nothing blocks TCP {self.config.port}.",
                retry=True,
            )
        if isinstance(exc, _rcb.RcbError):
            if exc.cause.code == 2:  # temporarily-unavailable: another client holds it
                return MmsError(f"{where}: {doing}: {exc}. Another client holds it.", retry=True)
            return MmsError(
                f"{where}: {doing}: the IED refused {exc.attribute} ({exc.cause}). Its "
                "report settings may be fixed by its configuration (SCL ReportSettings)."
            )
        if isinstance(exc, DataAccessError | ServiceError):
            return MmsError(
                f"{where}: {doing}: {exc}. Check the reference and its FC; discover() lists them."
            )
        return MmsError(f"{where}: {doing}: {exc}")


def run_with_reconnect(
    config: ServerConfig,
    on_report: Callable[[Report], None],
    stop_event: threading.Event,
    backoff: Sequence[float] = (1, 2, 5, 10),
    *,
    timeout: float = DEFAULT_TIMEOUT_S,
    heartbeat: float = HEARTBEAT_S,
    on_connect: Callable[[Session], None] | None = None,
    on_read: Callable[[Member, Values, int], None] | None = None,
    on_lost: Callable[[MmsError], None] | None = None,
) -> None:
    """Connect, enable ``config.reports`` and call `on_report` with each report,
    on this thread, until `stop_event` is set.

    `on_connect` runs once the blocks are enabled, before any report is
    delivered. ``config.reads`` are then read every interval, the first at
    once, each going to `on_read` with its receive time. `on_lost` hears the
    error behind every reconnect.

    A lost connection (closed, a request timing out, or a block the `heartbeat`
    read-back finds disabled) is retried after the next `backoff` delay, the
    last repeating, and the blocks enabled again; the delays start over once
    they are. A buffered block resumes after the last entry received, so what
    the IED buffered meanwhile arrives too. A configuration error raises
    MmsError, as does nothing a retry would fix. An exception from `on_report` ends the loop.
    """
    hooks = (on_connect, on_read, on_lost)
    originals: dict[str, dict[str, Any]] = {}  # block -> the attributes as the IED had them
    try:
        _run(config, on_report, stop_event, backoff, timeout, heartbeat, originals, hooks)
    finally:
        _restore_owed(config, originals, timeout)


def _restore_owed(
    config: ServerConfig, originals: dict[str, dict[str, Any]], timeout: float
) -> None:
    """One more association for settings no session restored: a stop that came
    between two connections, or a block an earlier session enabled alone."""
    owed = [text for text, changed in originals.items() if changed]
    if not owed:
        return
    session = Session(config, timeout=min(timeout, 2 * RELEASE_TIMEOUT_S))
    try:
        session.connect()
        session.restore(originals)
    except MmsError as exc:
        logger.warning("%s keep this client's settings: %s", ", ".join(owed), exc)
    finally:
        session.close(restore=False)


def _run(
    config: ServerConfig,
    on_report: Callable[[Report], None],
    stop_event: threading.Event,
    backoff: Sequence[float],
    timeout: float,
    heartbeat: float,
    originals: dict[str, dict[str, Any]],
    hooks: tuple[Any, Any, Any],
) -> None:
    on_connect, on_read, on_lost = hooks
    attempt = 0
    last: dict[str, bytes] = {}  # buffered block -> last EntryID received
    noted: set[tuple[str, str]] = set()  # block pairs already said to report the same data
    while not stop_event.is_set():
        session = Session(config, timeout=timeout)
        error: MmsError | None = None
        try:
            session.connect()
            session.enable_reports(
                config.reports,
                integrity_period=config.integrity_period,
                resume=last,
                originals=originals,
                write=config.write_block_settings,
                noted=noted,
                skip=config.skip_buffered,
            )
            polls = [[0.0, ref, interval] for ref, interval in config.reads]
            for _, ref, _ in polls:
                session.member(ref)  # a bad reference fails before anything is emitted
            if on_connect is not None:
                on_connect(session)
            attempt = 0
            due = time.monotonic() + heartbeat
            while not stop_event.is_set():
                # Wake for the next read due: a read interval may be shorter than POLL_S.
                wait = min([POLL_S, *(p[0] - time.monotonic() for p in polls)])
                report = session._next(max(wait, 0.0))
                if report is not None:
                    on_report(report)
                    if report.entry_id and any(report.entry_id):  # all zero means none
                        last[report.rcb] = report.entry_id
                now = time.monotonic()
                for poll in polls:
                    if now >= poll[0]:
                        member, values = session.read_values(poll[1])
                        if on_read is not None:
                            on_read(member, values, time.time_ns())
                        poll[0] = now + poll[2]
                if now >= due:
                    session._check()
                    due = time.monotonic() + heartbeat
        except MmsError as exc:
            if not exc.retry:
                raise
            error = exc
        finally:
            # A reconnect follows an error: restoring first would rewrite the block
            # twice and may purge the buffer a resume replays.
            session.close(restore=error is None or stop_event.is_set())
        if error is None:
            return
        if on_lost is not None:
            on_lost(error)
        delay = backoff[min(attempt, len(backoff) - 1)]
        attempt += 1
        logger.warning("%s Reconnecting in %gs.", error, delay)
        stop_event.wait(delay)


def browse(host: str, port: int = DEFAULT_PORT, *, timeout: float = DEFAULT_TIMEOUT_S) -> dict:
    """What a server offers, read over one short association: each logical
    device's data sets (with their member count) and report control blocks
    (data set, whether enabled, who holds it). Nothing is written."""
    out: dict[str, dict[str, list]] = {}
    with Session(ServerConfig(host, port), timeout=timeout) as session:
        model = session._call("discovering the data model", _discover)
        for node in model.logical_nodes():
            device = out.setdefault(node.ld, {"data_sets": [], "report_blocks": []})
            for name in node.data_sets:
                ref = f"{node.ld}/{node.name}${name}"
                device["data_sets"].append(
                    {"ref": ref, "members": len(session.dataset_members(ref))}
                )
            for block in (*node.control_blocks("BR"), *node.control_blocks("RP")):
                status = session._call(
                    f"reading {block.name}", lambda c, b=block: _rcb.read_status(c, b.object_name)
                )
                device["report_blocks"].append(
                    {
                        "ref": f"{block.ld}/{block.object_name.item}",
                        "buffered": block.fc == "BR",
                        "data_set": _dat_set(status),
                        "enabled": bool(status.rpt_ena),
                        "free": status.free,
                        "state": status.describe(),
                    }
                )
    return out


def _owner(owner: bytes | None) -> str | None:
    """A block's Owner as an address; None when all zero, absent or not an address."""
    if not owner or not any(owner) or len(owner) not in (4, 16):
        return None
    return str(ipaddress.ip_address(owner))


def _attribute(rcb: ObjectName, attribute: str) -> ObjectName:
    return ObjectName(f"{rcb.item}${attribute}", rcb.domain)


def _dat_set(status: _rcb.RcbStatus) -> str:
    """The block's DatSet as ``LD/LN$name``. 8-1 puts the logical device in it;
    some servers send ``LN$name`` alone, meaning the block's own device."""
    dat_set = status.dat_set or ""
    return dat_set if "/" in dat_set or not dat_set else f"{status.rcb.domain}/{dat_set}"


def _rcb_names(ref: str) -> list[ObjectName]:
    """The MMS names `ref` may mean: one, or the BR and RP readings of ``LD/LN.name``."""
    parsed = _parse(ref)
    if len(parsed.path) == 1 and parsed.fc in ("BR", "RP"):
        return [parsed.object_name]
    if len(parsed.path) == 1 and parsed.fc is None:
        return [parsed.with_fc(fc).object_name for fc in ("BR", "RP")]
    raise MmsError(
        f"{ref!r} is not a report control block reference. Write LD/LLN0$BR$name or LD/LLN0.name."
    )


def _parse(ref: str) -> Reference:
    try:
        return Reference.parse(ref)
    except ValueError as exc:
        raise MmsError(
            f"{ref!r} is not a reference ({exc}). Write LD/LN.DO.DA, LD/LN.DO.DA[FC] or "
            "LD/LN$FC$DO$DA."
        ) from None


def _ref(name: ObjectName | Reference) -> Ref:
    r = name if isinstance(name, Reference) else Reference.from_object_name(name)
    return r.name, r.fc or ""


def _reasons(reason: ReasonCode | None) -> tuple[str, ...]:
    return tuple(k for k, v in asdict(reason).items() if v) if reason is not None else ()


def _ns(t: datetime) -> int:
    return (t - _EPOCH) // timedelta(microseconds=1) * 1000


def _kind(mms_type: PrimitiveType) -> str:
    size = mms_type.size
    if mms_type.kind == "float":
        return "float64" if size == 64 else "float32"
    if mms_type.kind == "bit-string":
        return "bits" if size is not None and abs(size) <= 32 else "bytes"
    return _KINDS.get(mms_type.kind, "str")


def _leaves(mms_type: MmsType, path: tuple[str, ...] = ()) -> list[tuple[tuple[str, ...], str]]:
    """Every primitive below `mms_type` as ``(path, kind)``, in wire order. A UtcTime
    is two: the time, then its TimeQuality octet under the same path."""
    if isinstance(mms_type, StructureType):
        return [leaf for name, t in mms_type.components for leaf in _leaves(t, (*path, name))]
    if isinstance(mms_type, ArrayType):
        element = mms_type.element
        return [leaf for i in range(mms_type.count) for leaf in _leaves(element, (*path, str(i)))]
    if not isinstance(mms_type, PrimitiveType):
        raise ValueError(f"{'.'.join(path) or 'it'} has a named type ({mms_type})")
    if mms_type.kind == "utc-time":
        return [(path, "time"), (path, "time-quality")]
    return [(path, _kind(mms_type))]


def _flatten(data: Any, mms_type: MmsType) -> list[Any]:
    """`data`'s leaves as plain values, in `_leaves` order. A shape other than
    the type's raises ValueError: positions would name the wrong leaves."""
    if isinstance(mms_type, StructureType):
        parts, types = getattr(data, "members", None), [t for _, t in mms_type.components]
    elif isinstance(mms_type, ArrayType):
        parts, types = getattr(data, "elements", None), [mms_type.element] * mms_type.count
    elif isinstance(data, StructureData | ArrayData) or not isinstance(mms_type, PrimitiveType):
        raise ValueError("a structure where the type has a primitive")
    elif mms_type.kind == "utc-time":
        return [_leaf(data, "time"), getattr(data, "quality", None)]
    else:
        return [_leaf(data, _kind(mms_type))]
    if parts is None or len(parts) != len(types):
        raise ValueError(f"{type(data).__name__} where the type has {len(types)} components")
    return [v for part, t in zip(parts, types, strict=True) for v in _flatten(part, t)]


def _leaf(data: Any, kind: str) -> Any:
    if kind == "bits":
        return int.from_bytes(data.value, "big") >> data.unused_bits
    if kind == "time":
        return _ns(data.value)
    return str(data.value) if kind == "str" else data.value


def _clock_ok(data: Any) -> bool:
    """Whether `data` has time stamps and the IED vouches for each: TimeQuality
    (IEC 61850-7-2) without ClockFailure (0x40) or ClockNotSynchronized (0x20)."""
    stamps = list(_time_qualities(data))
    return bool(stamps) and not any(q & 0x60 for q in stamps)


def _clock_failed(data: Any) -> bool:
    """Whether a time stamp in `data` is flagged ClockFailure (0x40): IEC 61850-7-2
    has its value ignored."""
    return any(q & 0x40 for q in _time_qualities(data))


def _time_qualities(data: Any) -> Iterator[int]:
    if isinstance(data, TimestampData):
        yield data.quality
    for part in getattr(data, "members", None) or getattr(data, "elements", None) or ():
        yield from _time_qualities(part)


def _values(member: Member, mms_type: MmsType, data: Any) -> Values:
    flat = _flatten(data, mms_type)
    return tuple((ref, v) for (ref, _), v in zip(member.leaves, flat, strict=True))


def _plain(data: Any) -> Any:
    """An open61850 value in the GOOSE decoder's shapes: bit-strings of up to
    32 bits as their integer (Dbpos, Quality), longer ones as bytes; times as
    ns since the epoch; structures and arrays as lists."""
    if isinstance(data, BitStringData):
        bits = len(data.value) * 8 - data.unused_bits
        return int.from_bytes(data.value, "big") >> data.unused_bits if bits <= 32 else data.value
    if isinstance(data, TimestampData):
        return _ns(data.value)
    if isinstance(data, StructureData):
        return [_plain(m) for m in data.members]
    if isinstance(data, ArrayData):
        return [_plain(e) for e in data.elements]
    return data.value  # bool, int, float, str, bytes
