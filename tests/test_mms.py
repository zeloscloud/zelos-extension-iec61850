"""The MMS seam against open61850's own server, in process on loopback.

`data/mms.cid`: logical device IED1LD0 with a float measurand and a boolean
status, a data set of both, and one URCB and one BRCB on it.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from open61850.data import (
    BitStringData,
    FloatData,
    IntData,
    StructureData,
    TimestampData,
    UIntData,
)
from open61850.mms import ObjectName, rcb
from open61850.mms.types import PrimitiveType
from open61850.server import IedModel, MmsServer

from zelos_extension_iec61850 import mms
from zelos_extension_iec61850.mms import (
    MmsError,
    Report,
    ServerConfig,
    Session,
    _clock_failed,
    _clock_ok,
    _flatten,
    _restore_owed,
    run_with_reconnect,
)

SCL = Path(__file__).parent / "data" / "mms.cid"
LD = "IED1LD0"
WATT = f"{LD}/MMDC1.Watt.mag.f"
IND = f"{LD}/GGIO1.Ind1.stVal"
URCB = f"{LD}/LLN0$RP$urcbMeas01"
BRCB = f"{LD}/LLN0$BR$brcbMeas01"
GI = ("general_interrogation",)


def serve(port: int = 0) -> MmsServer:
    """A fresh model each time: a restart is an IED reboot, not a reused state."""
    server = MmsServer(IedModel.from_scl(SCL), "127.0.0.1", port)
    server.start()
    return server


@pytest.fixture
def server() -> Iterator[MmsServer]:
    server = serve()
    yield server
    server.stop()


@pytest.fixture
def session(server: MmsServer) -> Iterator[Session]:
    with Session(ServerConfig("127.0.0.1", server.port), timeout=2) as s:
        yield s


def next_report(session: Session, timeout: float = 2.0) -> Report:
    stop = threading.Event()
    timer = threading.Timer(timeout, stop.set)
    timer.start()
    try:
        report = next(session.reports(stop), None)
    finally:
        timer.cancel()
    assert report is not None, f"no report within {timeout}s"
    return report


def entries(report: Report) -> list[tuple]:
    return [(e.reference, e.fc, e.value, e.reasons) for e in report.entries]


@pytest.fixture
def loop(
    server: MmsServer, caplog: pytest.LogCaptureFixture
) -> Iterator[tuple[queue.Queue[Report], Callable]]:
    """`run_with_reconnect` on a thread, stopped and joined (bounded) at the end."""
    caplog.set_level(logging.INFO, logger="zelos_extension_iec61850.mms")  # for `connects`
    got: queue.Queue[Report] = queue.Queue()
    stop = threading.Event()
    threads: list[threading.Thread] = []

    def start(config: ServerConfig, **kwargs) -> None:
        thread = threading.Thread(
            target=run_with_reconnect, args=(config, got.put, stop), kwargs=kwargs, daemon=True
        )
        thread.start()
        threads.append(thread)

    yield got, start
    stop.set()
    for thread in threads:
        thread.join(3)
        assert not thread.is_alive(), "run_with_reconnect did not stop within 3s"


def connects(caplog: pytest.LogCaptureFixture) -> int:
    return sum(r.getMessage().endswith(": connected") for r in caplog.records)


def test_discover_lists_the_device_and_references_with_fc(session: Session) -> None:
    model = session.discover()
    assert list(model) == [LD]
    assert {(WATT, "MX"), (IND, "ST")} <= set(model[LD])


def test_read_returns_the_float_and_its_fc(server: MmsServer, session: Session) -> None:
    server.model.set(f"{WATT}[MX]", 12.5)
    assert session.read(WATT) == (12.5, "MX")  # FC looked up
    assert session.read(f"{WATT}[MX]") == (12.5, "MX")


def test_dataset_members_in_order(session: Session) -> None:
    assert session.dataset_members(f"{LD}/LLN0.dsMeas") == [(WATT, "MX"), (IND, "ST")]


@pytest.mark.parametrize(
    ("ref", "rcb"), [(URCB, URCB), (f"{LD}/LLN0.brcbMeas01", BRCB)], ids=["urcb", "brcb"]
)
def test_report_names_member_value_and_reason(
    server: MmsServer, session: Session, caplog: pytest.LogCaptureFixture, ref: str, rcb: str
) -> None:
    assert session.enable_reports([ref], integrity_period=0, write=True) == [rcb]
    gi = next_report(session)
    assert gi.rcb == rcb
    assert entries(gi) == [(WATT, "MX", 0.0, GI), (IND, "ST", False, GI)]

    server.model.set(f"{IND}[ST]", True)
    assert entries(next_report(session)) == [(IND, "ST", True, ("data_change",))]

    session.close()  # releases without complaint
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


def test_a_data_set_named_without_its_device_is_the_blocks_own() -> None:
    """Seen from a second stack: DatSet as ``LLN0$name``, where 8-1 has ``LD/LLN0$name``."""
    from open61850.mms import ObjectName

    from zelos_extension_iec61850.mms import _dat_set

    block = ObjectName("LLN0$RP$urcb01", LD)
    assert _dat_set(SimpleNamespace(rcb=block, dat_set="LLN0$dsMeas")) == f"{LD}/LLN0$dsMeas"
    assert _dat_set(SimpleNamespace(rcb=block, dat_set=f"{LD}/LLN0$dsMeas")) == f"{LD}/LLN0$dsMeas"
    assert _dat_set(SimpleNamespace(rcb=block, dat_set=None)) == ""


def test_reconnects_after_a_server_restart(
    server: MmsServer, loop, caplog: pytest.LogCaptureFixture
) -> None:
    got, start = loop
    port = server.port
    config = ServerConfig(
        "127.0.0.1", port, reports=[URCB, BRCB], integrity_period=0, write_block_settings=True
    )
    start(config, backoff=(0.2,), timeout=1)
    gis = [got.get(timeout=3) for _ in range(2)]
    assert {r.rcb for r in gis} == {URCB, BRCB}
    # Both blocks report the same data set: said once, with the first shared object.
    assert sum("both report" in r.getMessage() for r in caplog.records) == 1

    server.stop()
    restarted = serve(port)
    try:
        gis = [got.get(timeout=3) for _ in range(2)]  # both blocks enabled again
        assert {r.rcb for r in gis} == {URCB, BRCB}
        assert all(e.reasons == GI for r in gis for e in r.entries)

        restarted.model.set(f"{WATT}[MX]", 7.5)
        changes = [got.get(timeout=2) for _ in range(2)]
        assert {r.rcb for r in changes} == {URCB, BRCB}
        assert all(entries(r) == [(WATT, "MX", 7.5, ("data_change",))] for r in changes)
        assert connects(caplog) == 2
    finally:
        restarted.stop()


def test_a_buffered_block_resumes_after_a_dropped_link(server: MmsServer, loop) -> None:
    """Changes made while the link is down arrive after it, in order, stamped as recorded."""
    got, start = loop
    config = ServerConfig(
        "127.0.0.1", server.port, reports=[BRCB], integrity_period=0, write_block_settings=True
    )
    start(config, backoff=(0.5,), timeout=1)
    assert entries(got.get(timeout=3))[0][3] == GI
    server.model.set(f"{WATT}[MX]", 1.5)
    assert got.get(timeout=2).entries[0].value == 1.5

    server.connections[0].close()
    down_ns = time.time_ns()
    server.model.set(f"{WATT}[MX]", 2.5)
    server.model.set(f"{WATT}[MX]", 3.5)

    # The block stays reserved for ResvTms (5 s) after its client is gone.
    missed = [got.get(timeout=8) for _ in range(2)]
    assert [(r.entries[0].value, r.replayed) for r in missed] == [(2.5, True), (3.5, True)]
    assert all(abs(r.time_ns - down_ns) < 0.4e9 < r.rx_ns - down_ns for r in missed)
    gi = got.get(timeout=2)
    assert (entries(gi)[0][3], gi.replayed) == (GI, False)
    server.model.set(f"{WATT}[MX]", 4.5)
    live = got.get(timeout=2)
    assert (live.entries[0].value, live.replayed) == (4.5, False)
    assert not any(r.sqnum_gap for r in (*missed, gi, live))  # sqNum starts over with the block


def test_skipping_starts_a_buffered_block_after_its_newest_entry(
    server: MmsServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The entry written is the block's newest, once: `resume` then holds it as started. The
    write is what is checked: this server sends nothing it buffered on a plain enable."""
    config = ServerConfig("127.0.0.1", server.port)
    with Session(config, timeout=2.0) as first:  # a block buffers from its first enabling on
        first.enable_reports([BRCB], write=True)
        first.close(restore=False)
    server.model.set(f"{WATT}[MX]", 7.5)  # with no client: buffered

    asked, enable = [], rcb.enable
    monkeypatch.setattr(
        rcb, "enable", lambda c, n, s: (asked.append(s.entry_id), enable(c, n, s))[1]
    )
    resume: dict = {}
    with Session(config, timeout=2.0) as second:
        domain, _, item = BRCB.partition("/")
        newest = second._client.read(ObjectName(f"{item}$EntryID", domain)).value
        second.enable_reports([BRCB], resume=resume, skip=True)
    assert any(newest) and asked == [newest] and resume == {BRCB: bytes(8)}


def test_a_missed_report_is_flagged(
    server: MmsServer, session: Session, monkeypatch: pytest.MonkeyPatch
) -> None:
    session.enable_reports([URCB], integrity_period=0, write=True)
    assert next_report(session).sqnum_gap is False  # the first after an enable never is
    lost = iter([True])
    monkeypatch.setattr(mms, "is_report", lambda _m: not next(lost, False))  # one lost on the way
    flags = []
    for value in (1.5, 2.5, 3.5):
        server.model.set(f"{WATT}[MX]", value)
        if value > 1.5:
            flags.append(next_report(session).sqnum_gap)
    assert flags == [True, False]


def test_a_block_assigned_by_configuration_keeps_its_reservation(
    server: MmsServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ResvTms -1: one that names another owner is left alone; otherwise it is enabled and
    ResvTms never written. This server has no Owner and enforces no assignment: the Owner
    is put in the status read, and the writes are what is checked."""
    domain, _, item = BRCB.partition("/")
    block = server.reports.controls[(domain, item)]
    block.set_attr("ResvTms", IntData(-1))
    config, read = ServerConfig("127.0.0.1", server.port), rcb.read_status
    with monkeypatch.context() as patch, Session(config, timeout=2.0) as other:
        theirs = lambda c, n: replace(read(c, n), owner=bytes([10, 9, 9, 9]))  # noqa: E731
        patch.setattr(rcb, "read_status", theirs)
        with pytest.raises(MmsError, match="assigned .* to 10.9.9.9") as refused:
            other.enable_reports([BRCB])
        assert not refused.value.retry and not block.enabled
    triggers = block.attr("TrgOps")
    with Session(config, timeout=2.0) as ours:
        ours.enable_reports([BRCB], write=True)  # its settings are not ours to write either
        assert block.enabled and block.attr("ResvTms").value == -1
    assert not block.enabled and block.attr("ResvTms").value == -1
    assert block.attr("TrgOps") == triggers


def test_restore_leaves_a_block_another_client_holds(server: MmsServer) -> None:
    """Disabling it would stop that client's reports. No write is attempted: this server
    would refuse one."""
    config = ServerConfig("127.0.0.1", server.port)
    originals: dict = {}
    with Session(config, timeout=2.0) as first:
        first.enable_reports([BRCB], originals=originals, write=True)
        first.close(restore=False)
    with Session(config, timeout=2.0) as holder, Session(config, timeout=2.0) as late:
        holder.enable_reports([BRCB])
        writes: list = []
        late._client.write = lambda *a: writes.append(a)
        late.restore(originals)
    assert not writes and originals[BRCB]


def test_a_silent_server_is_noticed_and_reconnected(
    server: MmsServer, loop, caplog: pytest.LogCaptureFixture
) -> None:
    """open61850 sets no keepalive: a server that stops answering only shows
    through the heartbeat read timing out. Its stale association still holds
    the block until the server drops it, so the re-enable retries meanwhile."""
    hang = threading.Event()

    def stall_once(_connection, name):
        if hang.is_set() and name.item.endswith("$RptEna"):
            hang.clear()
            time.sleep(1.0)  # past the client's timeout
        return None

    server.read_hooks.append(stall_once)
    got, start = loop
    config = ServerConfig(
        "127.0.0.1", server.port, reports=[URCB], integrity_period=0, write_block_settings=True
    )
    start(config, backoff=(0.1,), timeout=0.3, heartbeat=0.2)
    assert entries(got.get(timeout=3))[0][3] == GI

    hang.set()
    assert entries(got.get(timeout=4))[0][3] == GI  # enabled again on a new association
    assert connects(caplog) >= 2


def test_a_block_gets_its_own_settings_back_on_close(server: MmsServer) -> None:
    """Also after a lost connection in between: the values first seen are the IED's."""
    config = ServerConfig("127.0.0.1", server.port)

    def settings(session: Session) -> list:
        domain, item = URCB.split("/")
        names = [ObjectName(f"{item}${a}", domain) for a in ("TrgOps", "OptFlds", "IntgPd")]
        return session._client.read_many(names)

    originals: dict = {}
    first = Session(config, timeout=2.0)
    first.connect()
    before = settings(first)
    first.enable_reports([URCB], originals=originals, write=True)
    assert all(a != b for a, b in zip(settings(first), before, strict=True))
    server.connections[0].close()  # lost: nothing restored
    first.close()

    with Session(config, timeout=2.0) as second:
        second.enable_reports([URCB], originals=originals, write=True)
    with Session(config, timeout=2.0) as third:
        assert settings(third) == before


def test_a_report_carries_its_blocks_buffer_time(server: MmsServer) -> None:
    domain, item = URCB.split("/")
    with Session(ServerConfig("127.0.0.1", server.port), timeout=2.0) as session:
        session._client.write(ObjectName(f"{item}$BufTm", domain), UIntData(3000))
        session.enable_reports([URCB], integrity_period=0, write=True)
        assert session._next(2.0).buf_tm_ns == 3 * 10**9


def test_write_mode_gives_a_buffered_block_no_integrity_period(server: MmsServer) -> None:
    """Its snapshots are buffered too while the client is away: they would push the changes out."""
    with Session(ServerConfig("127.0.0.1", server.port), timeout=2.0) as session:
        session.enable_reports([URCB, BRCB], write=True)
        names = [ObjectName(f"{r.split('/')[1]}$IntgPd", r.split("/")[0]) for r in (URCB, BRCB)]
        assert [p.value for p in session._client.read_many(names)] == [2000, 0]


def test_a_block_is_enabled_as_the_ied_holds_it(
    server: MmsServer, caplog: pytest.LogCaptureFixture
) -> None:
    """No setting written. This server's blocks have no trigger set: said, not fixed."""
    domain, item = BRCB.split("/")
    names = [ObjectName(f"{item}${a}", domain) for a in ("TrgOps", "OptFlds", "IntgPd")]
    with Session(ServerConfig("127.0.0.1", server.port), timeout=2.0) as session:
        before = session._client.read_many(names)
        session.enable_reports([BRCB])
        assert session._client.read_many(names) == before
    assert sum("will send no reports" in r.getMessage() for r in caplog.records) == 1


def test_settings_no_session_restored_are_written_back_at_the_end(server: MmsServer) -> None:
    """A stop between two connections: the last session closed for a retry, restoring nothing."""
    config = ServerConfig("127.0.0.1", server.port)
    domain, item = URCB.split("/")
    names = [ObjectName(f"{item}${a}", domain) for a in ("TrgOps", "OptFlds", "IntgPd")]
    originals: dict = {}
    with Session(config, timeout=2.0) as session:
        before = session._client.read_many(names)
        session.enable_reports([URCB], originals=originals, write=True)
        session.close(restore=False)

    _restore_owed(config, originals, 2.0)
    with Session(config, timeout=2.0) as after:
        assert after._client.read_many(names) == before
    assert not any(originals.values())


def test_a_time_stamp_is_vouched_for_whatever_else_its_object_holds() -> None:
    def measured(time_quality: int) -> StructureData:
        t = TimestampData(datetime.now(UTC), time_quality)
        return StructureData([StructureData([FloatData(1.5)]), BitStringData(b"\x00\x00", 3), t])

    assert _clock_ok(measured(0x0A))
    assert not _clock_ok(measured(0x2A))  # ClockNotSynchronized
    assert _clock_failed(measured(0x4A)) and not _clock_failed(measured(0x2A))
    # The octet itself is a leaf beside the time.
    utc = PrimitiveType("utc-time")
    assert _flatten(TimestampData(datetime.fromtimestamp(1, UTC), 0x4A), utc) == [10**9, 0x4A]
    assert not _clock_ok(FloatData(1.5))  # no time stamp at all


def test_a_close_before_a_reconnect_keeps_the_buffer(server: MmsServer) -> None:
    """Restoring the settings there would purge what the resume replays."""
    config = ServerConfig("127.0.0.1", server.port)
    originals: dict = {}
    first = Session(config, timeout=2.0)
    first.connect()
    first.enable_reports([BRCB], originals=originals, write=True)
    last = next_report(first).entry_id
    first.close(restore=False)

    server.model.set(f"{WATT}[MX]", 7.5)  # with no client: buffered
    with Session(config, timeout=2.0) as second:
        second.enable_reports([BRCB], resume={BRCB: last}, originals=originals, write=True)
        report = next_report(second)
        assert report.replayed and [e.value for e in report.entries] == [7.5]
