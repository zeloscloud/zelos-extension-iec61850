"""MMS rows in the station tree, against open61850's own server in process.

Same-stack: client and server share one codec, so these pin the mapping from
reports and reads to rows, not wire interoperability.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
import zelos_sdk
from open61850.server import MmsServer

from zelos_extension_iec61850.capture import ConfigError
from zelos_extension_iec61850.mms import Member, Report, ReportEntry, ServerConfig
from zelos_extension_iec61850.station import MmsStation, Tree, parse_servers

from .test_mms import IND, LD, URCB, serve

OBJ = f"{LD}/LLN0$RP$urcbObj01"
POS = f"{LD}/XSWI1/Pos"
PROVENANCE = ["src", "rcb", "rpt_sqnum", "reason"]


class Recorder:
    """A trace source that keeps what it is given."""

    def __init__(self) -> None:
        self.schemas: dict[str, list[str]] = {}
        self.rows: list[tuple[str, dict[str, Any]]] = []
        self.at: list[int] = []

    def add_event(self, name: str, fields: list) -> None:
        self.schemas[name] = [f.name for f in fields]

    def log_at(self, time_ns: int, name: str, row: dict[str, Any]) -> None:
        assert set(row) <= set(self.schemas[name]), f"{name}: undeclared field in {row}"
        self.rows.append((name, row))
        self.at.append(time_ns)

    def of(self, name: str) -> list[dict[str, Any]]:
        return [row for event, row in self.rows if event == name]

    def wait(self, name: str, count: int, timeout: float = 3.0) -> list[dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while len(self.of(name)) < count and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(self.of(name)) >= count, f"{name}: {self.of(name)}"
        return self.of(name)


@pytest.fixture
def server() -> Iterator[MmsServer]:
    server = serve()
    yield server
    server.stop()


@pytest.fixture
def station() -> Iterator[Callable[..., MmsStation]]:
    started: list[MmsStation] = []

    def start(tree: Tree, port: int, **config: Any) -> MmsStation:
        fatal = threading.Event()
        s = MmsStation(
            ServerConfig(
                "127.0.0.1", port, integrity_period=0, write_block_settings=True, **config
            ),
            tree,
            on_fatal=fatal.set,
            timeout=2,
            backoff=(0.2,),
        )
        s.fatal_event = fatal
        s.start()
        started.append(s)
        return s

    yield start
    for s in started:
        s.stop()


def test_a_report_becomes_one_row_per_data_object_and_one_for_the_block(server, station) -> None:
    out = Recorder()
    s = station(Tree(out), server.port, reports=[OBJ], reads=[(f"{IND}[ST]", 0.1)])

    gi = out.wait(POS, 1)[0]
    assert out.schemas[POS] == ["stVal", "q", "t", "t_quality", *PROVENANCE]
    assert gi == {
        "stVal": 0,
        "q": 0,
        "t": 0,
        "t_quality": 0,
        "src": "report",
        "rcb": OBJ,
        "rpt_sqnum": 0,
        "reason": 16,
    }

    server.model.set(f"{LD}/XSWI1.Pos.stVal[ST]", 2)
    change = out.wait(POS, 2)[1]
    assert (change["stVal"], change["reason"], change["rpt_sqnum"]) == (2, 1, 1)
    assert len(out.of(f"{LD}/MMDC1/Watt")) == 1  # not in the second report: no row

    block = out.wait(f"{LD}/LLN0/RP/urcbObj01", 2)
    assert [(b["sqNum"], b["n_included"], b["reasons"]) for b in block] == [(0, 2, 16), (1, 1, 1)]
    assert [b["sqnum_gap"] for b in block] == [False, False]
    assert block[0]["datSet"] == f"{LD}/LLN0$dsObj"

    assert out.wait(f"{LD}/GGIO1/Ind1", 2)[0] == {"stVal": False, "src": "read"}
    assert out.of(f"{LD}/LLN0/NamPlt") == [{"vendor": "", "swRev": "", "src": "read"}]
    status = s.status()
    assert (status["state"], status["report_blocks"], status["connects"]) == ("connected", [OBJ], 1)


def test_a_row_holds_only_what_the_report_carried(server, station) -> None:
    out = Recorder()
    station(Tree(out), server.port, reports=[URCB])
    out.wait(f"{LD}/MMDC1/Watt", 1)
    assert out.schemas[f"{LD}/MMDC1/Watt"] == [
        "mag_f",
        *PROVENANCE,
    ]  # the data set's attribute only

    server.model.set(f"{IND}[ST]", True)
    assert out.wait(f"{LD}/GGIO1/Ind1", 2)[1]["stVal"] is True
    assert len(out.of(f"{LD}/MMDC1/Watt")) == 1


def test_a_replayed_report_sits_where_it_happened_by_the_ieds_own_clock() -> None:
    tree = Tree(out := Recorder())
    tree.register("ied", [], [URCB])

    def report(rx_s: int, ied_s: int, replayed: bool = False) -> Report:
        return Report(
            URCB, "r", rx_s * 10**9, 0, ied_s * 10**9, None, None, None, None, (), replayed
        )

    # An IED with no time sync, 1000 s behind. Its backlog waits for the first live report.
    assert tree.log_report(report(5000, 3990, replayed=True)) == 0 and not out.at
    tree.log_report(report(5000, 4000))
    tree.log_report(report(5030, 4010, replayed=True))
    assert out.at == [4990 * 10**9, 5000 * 10**9, 5010 * 10**9]
    # A new connection: the reading starts over, and what still waited goes where it arrived.
    tree.settle([URCB])
    assert tree.log_report(report(6000, 4990, replayed=True)) == 0
    assert tree.settle([URCB]) == 1 and out.at[-1] == 6000 * 10**9


def test_a_change_sits_at_the_time_stamp_the_ied_gave_it() -> None:
    pos = f"{LD}/XSWI9.Pos"
    member = Member(
        pos, "ST", ((f"{pos}.stVal", "bits"), (f"{pos}.q", "bits"), (f"{pos}.t", "time"))
    )

    def placed(
        tree: Tree,
        rx_ms: int,
        t_ms: int,
        reason: str = "data_change",
        ok: bool = True,
        failed: bool = False,
    ) -> int:
        """Where the data object's row lands, ms, for a report arriving at rx_ms."""
        values = ((f"{pos}.stVal", 2), (f"{pos}.q", 0), (f"{pos}.t", t_ms * 10**6))
        entry = ReportEntry(pos, "ST", None, (reason,), None, values, ok, failed)
        tree.log_report(Report(URCB, "r", rx_ms * 10**6, 0, None, None, None, None, None, (entry,)))
        return tree.source.at[-2] // 10**6  # its row, then the block's

    def tree() -> Tree:
        made = Tree(Recorder())
        made.register("ied", [member], [URCB])
        return made

    # A clock the IED vouches for, in step with ours: `t` as it is. A repeat stays with its report.
    synced = tree()
    assert placed(synced, 100_000, 99_960) == 99_960
    assert placed(synced, 102_000, 99_960, "integrity") == 102_000
    # Its report held back 2 s by the block's buffer time: still `t`.
    assert placed(synced, 104_000, 101_900) == 101_900
    # An hour behind and said so: two changes 200 ms apart stay 200 ms apart, however they arrive.
    behind = tree()
    assert placed(behind, 200_000, 200_000 - 3_600_005, ok=False) == 200_000
    assert placed(behind, 200_500, 200_200 - 3_600_005, ok=False) == 200_200
    # The same `t` again, from an IED that does not stamp every change: with its report.
    assert placed(behind, 200_600, 200_200 - 3_600_005, ok=False) == 200_600
    # Two minutes on its clock has drifted 2 s: the old reading is gone, so with its report.
    assert placed(behind, 320_000, 318_000 - 3_600_005, ok=False) == 320_000
    # Its clock then steps back an hour: nothing to place by, so with its report.
    assert placed(behind, 321_000, 321_000 - 7_200_000, ok=False) == 321_000
    # A clock the IED says has failed: the row keeps `t` and sits with its report, and the
    # stamp takes no part in placing the next change.
    broken = tree()
    assert placed(broken, 200_000, 200_000 - 3_600_005, ok=False) == 200_000
    assert placed(broken, 200_500, 900_000_000, ok=False, failed=True) == 200_500
    assert broken.source.rows[-2][1]["t"] == 900_000_000 * 10**6
    assert placed(broken, 200_900, 200_700 - 3_600_005, ok=False) == 200_700
    # Vouched for, yet two hours off (a time zone): not believed as it is.
    assert placed(tree(), 300_000, 300_000 - 7_200_000) == 300_000


def test_changes_sharing_a_report_keep_their_spacing() -> None:
    """An IED with no time sync, an hour behind, a 1 s buffer time: two changes 600 ms apart."""
    members = [
        Member(f"{LD}/XSWI{n}.Pos", "ST", ((f"{LD}/XSWI{n}.Pos.t", "time"),)) for n in (8, 9)
    ]
    bare = Member(f"{LD}/GGIO9.Ind", "ST", ((f"{LD}/GGIO9.Ind.stVal", "bool"),))
    watts = Member(f"{LD}/MMXU9.TotW", "MX", ((f"{LD}/MMXU9.TotW.t", "time"),))
    behind = 3_600_000

    def report(
        rx_ms: int, entry_ms: int, t_ms: tuple[int, ...], replayed: bool = False, more: Any = ()
    ) -> Report:
        entries = tuple(
            ReportEntry(
                m.reference, "ST", None, ("data_change",), None, ((f"{m.reference}.t", t * 10**6),)
            )
            for m, t in zip(members, t_ms, strict=False)
        ) + tuple(more)
        return Report(
            URCB, "r", rx_ms * 10**6, 0, entry_ms * 10**6, None, None, None, None, entries, replayed
        )

    def rows(reports: list[Report]) -> list[int]:
        tree = Tree(out := Recorder())
        tree.register("ied", [*members, bare, watts], [URCB])
        for r in reports:
            tree.log_report(r)
        return [
            at // 10**6
            for at, (name, _) in zip(out.at, out.rows, strict=True)
            if "XSWI" in name or "MMXU" in name
        ]

    first, second = 200_000 - behind, 200_600 - behind
    # Live, the report 400 ms after the newer change: 600 ms apart, whichever is listed first.
    assert rows([report(201_000, first, (first, second))]) == [200_400, 201_000]
    assert rows([report(201_000, first, (second, first))]) == [201_000, 200_400]
    # A report that left at once (a general interrogation) within the last minute places
    # the entry: both where they happened. Not where a change in it has no `t`.
    asked = report(150_000, 150_000 - behind, ())
    assert rows([asked, report(201_000, first, (first, second))]) == [200_000, 200_600]
    assert rows(
        [report(130_000, 130_000 - behind, ()), report(201_000, first, (first, second))]
    ) == [
        200_400,
        201_000,
    ]
    unstamped = ReportEntry(
        bare.reference, "ST", None, ("data_change",), None, ((f"{bare.reference}.stVal", True),)
    )
    assert rows([asked, report(201_000, first, (first, second), more=[unstamped])]) == [
        200_400,
        201_000,
    ]
    # Nor a measured value: the IED may have overwritten it, the entry still its first change's.
    again = ReportEntry(
        watts.reference,
        "MX",
        None,
        ("data_change",),
        None,
        ((f"{watts.reference}.t", second * 10**6),),
    )
    assert rows([asked, report(201_000, first, (), more=[again])]) == [201_000]
    # Nor with a member the IED refused: it may have been the entry's first change.
    refused = ReportEntry(bare.reference, "ST", None, ("data_change",), "object-access-denied")
    assert rows([asked, report(201_000, first, (second,), more=[refused])]) == [201_000]
    # Nor with a `t` an hour before the rest, from an IED that does not stamp every change.
    assert rows([asked, report(201_000, first, (first, first - behind))]) == [201_000, 201_000]
    # Nor a segment of a report sent in several: the entry's first change may be in another.
    part = replace(report(201_000, first, (second,)), segment=True)
    assert rows([asked, part]) == [201_000]
    # Replayed, then a live report to place the entry by: its time is the first change's,
    # the second 600 ms after it, whatever clock `t` is on.
    live = report(300_000, 300_000 - behind, ())
    for t in (first, 5_000):
        assert rows([report(300_000, first, (t, t + 600), replayed=True), live]) == [
            200_000,
            200_600,
        ]
    # A minute after the first: with the entry. Never after the report arrived.
    assert rows([report(300_000, first, (first, first + 60_000), replayed=True), live]) == [
        200_000,
        200_000,
    ]
    late = 299_800 - behind
    assert rows([report(300_000, late, (late, late + 600), replayed=True), live]) == [
        299_800,
        300_000,
    ]


def test_a_change_reported_with_its_time_stamp_lands_on_it(server, station) -> None:
    """Through the real decode: the IED stamps the object 40 ms before the report leaves."""
    out = Recorder()
    station(Tree(out), server.port, reports=[OBJ])
    out.wait(POS, 1)

    stamp = datetime.now(UTC) - timedelta(milliseconds=40)
    with server.model.batch():
        server.model.set(f"{LD}/XSWI1.Pos.t[ST]", stamp)
        server.model.set(f"{LD}/XSWI1.Pos.stVal[ST]", 2)
    change = out.wait(POS, 2)[1]
    at = out.at[[i for i, (name, _) in enumerate(out.rows) if name == POS][1]]
    assert change["stVal"] == 2 and at == change["t"]
    assert abs(at - int(stamp.timestamp() * 1e9)) < 1_000_000


def test_a_three_phase_change_lands_on_its_phases_time_stamp(server, station) -> None:
    """A WYE is one measurement, its phases stamped alike: the row sits at their `t`."""
    out = Recorder()
    amps = f"{LD}/MMXU1/A"
    station(Tree(out), server.port, reports=[f"{LD}/LLN0$RP$urcbWye01"])
    out.wait(amps, 1)

    stamp = datetime.now(UTC) - timedelta(milliseconds=40)
    with server.model.batch():
        server.model.set(f"{LD}/MMXU1.A.phsA.t[MX]", stamp)
        server.model.set(f"{LD}/MMXU1.A.phsB.t[MX]", stamp)
        server.model.set(f"{LD}/MMXU1.A.phsA.cVal.mag.f[MX]", 101.5)
    change = out.wait(amps, 2)[1]
    at = out.at[[i for i, (name, _) in enumerate(out.rows) if name == amps][1]]
    assert change["phsA_cVal_mag_f"] == 101.5
    assert at == change["phsA_t"] == change["phsB_t"]


def test_a_block_the_server_lacks_stops_the_station_with_the_reason(server, station) -> None:
    s = station(Tree(Recorder()), server.port, reports=[f"{LD}/LLN0$RP$nope01"])
    assert s.fatal_event.wait(3)
    assert "no report control block" in str(s.fatal)
    assert s.status()["state"] == "failed"


def test_two_servers_with_the_same_logical_device_are_refused(server, station) -> None:
    other = serve()
    try:
        tree = Tree(out := Recorder())
        station(tree, server.port, label="a", reports=[OBJ])
        out.wait(POS, 1)
        second = station(tree, other.port, label="b", reports=[OBJ])
        assert second.fatal_event.wait(3)
        assert "served by both a and b" in str(second.fatal)
    finally:
        other.stop()


def test_rows_reach_a_trace_file_through_the_sdk(server, station, tmp_path) -> None:
    """The declared types take the values: nothing is refused on the way to disk."""
    namespace = zelos_sdk.TraceNamespace("station-test")
    path = tmp_path / "station.trz"
    with zelos_sdk.TraceWriter(str(path), namespace=namespace):
        source = zelos_sdk.TraceSource("IEC-61850", namespace=namespace)
        s = station(Tree(source), server.port, reports=[OBJ], reads=[(f"{IND}[ST]", 0.1)])
        deadline = time.monotonic() + 3
        while s.status()["rows"] < 6 and time.monotonic() < deadline:
            time.sleep(0.02)
        s.stop()
        source.flush()
        namespace.drain()
    with zelos_sdk.TraceReader(str(path)) as reader:
        events = {e.name for src in reader.list_fields() for e in src.events}
    assert {POS, f"{LD}/MMDC1/Watt", f"{LD}/LLN0/RP/urcbObj01", f"{LD}/GGIO1/Ind1"} <= events


@pytest.mark.parametrize(
    ("servers", "message"),
    [
        ([{"host": ""}], "needs a 'host'"),
        ([{"host": "10.0.0.1"}], "nothing to acquire"),
        ([{"host": "10.0.0.1", "reports": ["LD0/MMXU1.TotW.mag.f"]}], "not a report control block"),
        ([{"host": "h", "reports": ["L/LLN0$RP$a"]}] * 2, "already configured"),
    ],
)
def test_bad_server_config_is_refused_by_entry(servers: list, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_servers({"servers": servers})
