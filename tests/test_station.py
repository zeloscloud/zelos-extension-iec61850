"""The station layer against a test server in process: configuration in, rows
in a trace file out. No agent: each run records to a file of its own.

`data/mms.cid`: logical device IED1LD0. `urcbObj01` reports whole data objects,
`urcbMeas01` a float and a boolean attribute; `brcbTrg01` is a buffered block
with its triggers configured.

The last tests need no server: the configuration checks, and the log and the
stop against a stand-in Station.
"""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import zelos_sdk
from open61850.data import OctetStringData
from open61850.server import IedModel, MmsServer

from zelos_extension_iec61850 import actions, station
from zelos_extension_iec61850.capture import ConfigError
from zelos_extension_iec61850.station import MmsStation, ServerConfig, Stations, parse_servers

from .conftest import needs_mms
from .test_e2e import _column

SCL = Path(__file__).parent / "data" / "mms.cid"
LD = "IED1LD0"
WATT = f"{LD}/MMDC1.Watt.mag.f[MX]"
IND = f"{LD}/GGIO1.Ind1.stVal[ST]"
OBJ = f"{LD}/LLN0$RP$urcbObj01"
URCB = f"{LD}/LLN0$RP$urcbMeas01"
BRCB = f"{LD}/LLN0$BR$brcbTrg01"


@pytest.fixture
def server() -> Iterator[MmsServer]:
    server = MmsServer(IedModel.from_scl(SCL), "127.0.0.1", 0)
    server.start()
    yield server
    server.stop()


@contextlib.contextmanager
def recording(trace: Path, port: int, *, skip: bool = True, **entry: Any) -> Iterator[MmsStation]:
    """One configured server acquired into `trace`, stopped in order at the end."""
    config = {
        "servers": [{"host": "127.0.0.1", "port": port, "name": "ied", **entry}],
        "advanced": {"skip_buffered_reports": skip},
    }
    namespace = zelos_sdk.TraceNamespace(trace.stem)
    with zelos_sdk.TraceWriter(str(trace), namespace=namespace):
        source = zelos_sdk.TraceSource("IEC-61850", namespace=namespace)
        stations = Stations(parse_servers(config), source)
        stations.start()
        try:
            yield stations.all[0]
        finally:
            stations.stop()
            namespace.drain()


def wait(done: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not done() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert done()


def fields(trace: Path, event: str) -> set[str]:
    with zelos_sdk.TraceReader(str(trace)) as reader:
        found = {e.name: {f.name for f in e.fields} for s in reader.list_fields() for e in s.events}
    return found[event]


@needs_mms
def test_reports_and_a_polled_read_become_rows(server: MmsServer, tmp_path: Path) -> None:
    trace = tmp_path / "rows.trz"
    reads = [{"ref": IND, "interval_s": 0.1}]
    with recording(
        trace, server.port, reports=[OBJ], reads=reads, write_block_settings=True
    ) as ied:
        wait(lambda: ied.status()["reports"] >= 1)
        server.model.set(f"{LD}/XSWI1.Pos.stVal[ST]", 2)
        wait(lambda: ied.status()["reports"] >= 2 and ied.status()["reads"] >= 2)
        status = ied.status()
    assert (status["state"], status["report_blocks"], status["connects"]) == ("connected", [OBJ], 1)

    # One event per data object, its attributes as fields; the general
    # interrogation, then the change. Integrity reports (reason 8) may fall between.
    provenance = {"src", "rcb", "rpt_sqnum", "reason"}
    assert fields(trace, f"{LD}/XSWI1/Pos") == {"stVal", "q", "t", "t_quality", *provenance}
    pos = _column(trace, f"{LD}/XSWI1/Pos.stVal", "reason", "rcb", "src")
    assert [r[:4] for r in pos if r[1] != 8] == [(0, 16, OBJ, "report"), (2, 1, OBJ, "report")]
    # One row per report at the block, with what it carried.
    block = _column(trace, f"{LD}/LLN0/RP/urcbObj01.sqNum", "n_included", "reasons", "datSet")
    assert [r[:4] for r in block][:1] == [(0, 2, 16, f"{LD}/LLN0$dsObj")]
    assert (1, 1) in [r[1:3] for r in block]
    # The polled read, beside the reports.
    polled = _column(trace, f"{LD}/GGIO1/Ind1.stVal", "src")
    assert len(polled) >= 2 and {r[:2] for r in polled} == {(False, "read")}
    assert [r[0] for r in _column(trace, "ied/connection.state")] == ["connected", "stopped"]


@needs_mms
def test_a_block_with_written_settings_gets_its_own_back_at_stop(
    server: MmsServer, tmp_path: Path
) -> None:
    from zelos_packet import iec61850

    def held() -> list:
        attributes = ("TrgOps", "OptFlds", "IntgPd")
        return [iec61850.read("127.0.0.1", server.port, f"{URCB}${a}")[0] for a in attributes]

    before = held()
    with recording(
        tmp_path / "settings.trz", server.port, reports=[URCB], write_block_settings=True
    ) as ied:
        wait(lambda: ied.status()["reports"] >= 1)
        assert all(a != b for a, b in zip(held(), before, strict=True))
    assert held() == before
    assert ied.status()["owed"] == []


@needs_mms
def test_a_buffered_block_starts_at_now_unless_asked_for_what_it_holds(
    server: MmsServer, tmp_path: Path
) -> None:
    """A device whose disabled block names its newest entry, and that sends a
    client everything it holds unless the client names the entry to start after.
    This test server names the last entry it sent and starts after that one:
    `run` and the hook make it the device."""
    domain, item = BRCB.split("/")
    block = server.reports.controls[domain, item]
    named: list[bool] = []

    def hook(_connection: object, name: Any, value: Any) -> None:
        if name.item == f"{item}$EntryID":
            named.append(True)
        elif name.item == f"{item}$RptEna" and value.value:
            if not named:
                block.set_attr("EntryID", OctetStringData(bytes(8)))
            named.clear()

    server.write_hooks.insert(0, hook)

    def run(name: str, *, skip: bool) -> list[tuple]:
        newest = block.next_entry - 1 if block.buffer else 0
        block.set_attr("EntryID", OctetStringData(newest.to_bytes(8, "big")))
        trace = tmp_path / f"{name}.trz"
        with recording(trace, server.port, skip=skip, reports=[BRCB]) as ied:
            wait(lambda: ied.status()["reports"] >= 1)
            time.sleep(0.2)
        return [r[:2] for r in _column(trace, f"{LD}/MMDC1/Watt.mag_f", "reason")]

    assert run("first", skip=True) == [(0.0, 16)]  # the block buffers from here on
    server.model.set(WATT, 1.5)
    server.model.set(WATT, 2.5)
    # The default: the trace starts at now, with the current value.
    assert run("fresh", skip=True) == [(2.5, 16)]
    server.model.set(WATT, 3.5)
    # Asked for: everything the block holds, then the current value.
    rows = run("all", skip=False)
    assert [r for r in rows if r[1] == 1] == [(1.5, 1), (2.5, 1), (3.5, 1)]
    assert rows[-1] == (3.5, 16)


@needs_mms
def test_what_the_server_lacks_is_logged_once_and_the_rest_keeps_running(
    server: MmsServer, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    nope = f"{LD}/LLN0$RP$nope01"
    reads = [{"ref": f"{LD}/GGIO1.Nope.stVal", "interval_s": 0.1}, {"ref": IND, "interval_s": 0.1}]
    with recording(tmp_path / "lacks.trz", server.port, reports=[nope, OBJ], reads=reads) as ied:
        wait(lambda: "no such block" in caplog.text and ied.status()["reads"] >= 2)
        status = ied.status()
    assert (status["state"], status["report_blocks"]) == ("connected", [OBJ])
    said = [(r.levelname, r.getMessage()) for r in caplog.records if r.levelno > logging.INFO]
    assert said == [
        (
            "WARNING",
            f"ied: {nope}: The block was not enabled: the server has no such block. "
            "It is tried again at the next connection.",
        ),
        (
            "WARNING",
            f"ied: {LD}/GGIO1.Nope.stVal: The server has the reference under no functional "
            "constraint; it is not read.",
        ),
    ]


@needs_mms
def test_browse_says_which_blocks_are_free_and_a_silent_block_is_logged_once(
    server: MmsServer, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO)
    measurements = {"buffered": False, "data_set": f"{LD}/LLN0$dsMeas"}
    free = {"enabled": False, "free": True, "state": "free"}
    # `urcbMeas01` has no trigger set: enabled as it is, it reports nothing.
    with recording(tmp_path / "silent.trz", server.port, reports=[URCB]) as ied:
        wait(lambda: "integrity trigger is set" in caplog.text)
        result = actions.browse("127.0.0.1", server.port)
        time.sleep(1.2)  # the log loop comes round again
        assert ied.status()["issues"]["no_triggers"] == 1
    assert result["status"] == "success"
    device = result["logical_devices"][LD]
    assert {"ref": f"{LD}/LLN0$dsObj", "members": 2} in device["data_sets"]
    blocks = {block["ref"]: block for block in device["report_blocks"]}
    assert blocks[BRCB] == {"ref": BRCB, **measurements, "buffered": True, **free}
    assert blocks[OBJ] == {"ref": OBJ, "buffered": False, "data_set": f"{LD}/LLN0$dsObj", **free}
    held = {"enabled": True, "free": False, "state": "enabled, reserved"}
    assert blocks[URCB] == {"ref": URCB, **measurements, **held}
    silent = [r for r in caplog.records if "integrity trigger is set" in r.getMessage()]
    assert [(r.levelname, r.getMessage().split(": ")[:2]) for r in silent] == [
        ("INFO", ["ied", URCB])
    ]
    # Released at the stop: free again.
    after = actions.browse("127.0.0.1", server.port)["logical_devices"][LD]["report_blocks"]
    assert {**blocks[URCB], **free} in after

    server.stop()
    refused = actions.browse("127.0.0.1", server.port)
    assert refused["status"] == "error" and "no TCP connection" in refused["message"]


@needs_mms
def test_a_bad_reference_refuses_the_start_by_server() -> None:
    servers = parse_servers({"servers": [{"host": "h", "reports": ["LD0/MMXU1.TotW.mag.f"]}]})
    with pytest.raises(ConfigError, match=r"MMS server h: block .* not LD/LN\$BR\$name"):
        Stations(servers)


def test_config_maps_onto_the_station() -> None:
    entry = {"host": "10.0.0.5", "reports": [" L/LLN0$RP$a "], "reads": [{"ref": "L/MMXU1.TotW"}]}
    [server] = parse_servers({"servers": [entry]})
    assert (server.host, server.port, server.name) == ("10.0.0.5", 102, "10_0_0_5")
    assert (server.reports, server.reads) == (("L/LLN0$RP$a",), (("L/MMXU1.TotW", 1.0),))
    assert (server.write_block_settings, server.catch_up) == (False, False)
    [server] = parse_servers({"servers": [entry], "advanced": {"skip_buffered_reports": False}})
    assert server.catch_up


@pytest.mark.parametrize(
    ("servers", "message"),
    [
        ([{"host": ""}], "needs a 'host'"),
        ([{"host": "10.0.0.1"}], "nothing to acquire"),
        ([{"host": "h", "reports": ["L/LLN0$RP$a"]}] * 2, "already configured"),
        (
            [{"host": "a", "reports": ["L/LLN0$RP$a"]}, {"host": "b", "reads": [{"ref": "L/X.Y"}]}],
            "logical device L is named in the 'reports' or 'reads' of both this server and "
            "server a",
        ),
    ],
)
def test_bad_server_config_is_refused_by_entry(servers: list, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_servers({"servers": servers})


def _ied(**entry: Any) -> dict:
    return {"servers": [{"host": "h", "name": "ied", "reports": ["L/LLN0$RP$a"], **entry}]}


@pytest.mark.parametrize(
    ("config", "message"),
    [
        ({"servers": "h"}, "'servers' must be a list, not 'h'."),
        ({"servers": ["h"]}, "Server 1 must be an object, not 'h'."),
        ({"servers": [{"host": 5}]}, "Server 1: 'host' must be a string, not 5."),
        (
            _ied(write_block_settings="false"),
            "'write_block_settings' must be true or false, not 'false'.",
        ),
        (_ied(port="102"), "'port' must be a whole number from 1 to 65535, not '102'."),
        (_ied(port=0), "'port' must be a whole number from 1 to 65535, not 0."),
        (_ied(port=True), "'port' must be a whole number from 1 to 65535, not True."),
        (_ied(reports="L/LLN0$RP$a"), "'reports' must be a list, not 'L/LLN0$RP$a'."),
        (_ied(reports=[5]), "'reports' item 1 must be a non-empty string, not 5."),
        (_ied(reports=["L/a", " "]), "'reports' item 2 must be a non-empty string, not ' '."),
        (_ied(reads=["L/X.Y"]), "'reads' item 1 must be an object, not 'L/X.Y'."),
        (_ied(reads=[{"ref": 5}]), "'reads' item 1 'ref' must be a non-empty string, not 5."),
        (
            _ied(reads=[{"ref": "L/X.Y", "interval_s": "1"}]),
            "'reads' item 1 'interval_s' must be a number above 0, not '1'.",
        ),
        (
            _ied(reads=[{"ref": "L/X.Y", "interval_s": 0}]),
            "'reads' item 1 'interval_s' must be a number above 0, not 0.",
        ),
        (
            {**_ied(), "advanced": {"skip_buffered_reports": "false"}},
            "Advanced: 'skip_buffered_reports' must be true or false, not 'false'.",
        ),
    ],
)
def test_a_mistyped_option_is_one_error_naming_the_server_and_the_key(
    config: dict, message: str
) -> None:
    with pytest.raises(ConfigError) as refused:
        parse_servers(config)
    assert str(refused.value) in (message, f"Server 1 (ied): {message}")


class StopTimeout(RuntimeError):
    pass


class FakeStation:
    """Stands in for the MMS client's Station. As there, `status()` waits out a
    `stop()` in progress and `warnings()` does not."""

    def __init__(self, _host: str, _port: int, *, name: str, **_: Any) -> None:
        self.name = name
        self.state = "connected"
        self.error: tuple[str | None, str | None] = (None, None)  # code, message
        self.owed: list[str] = []
        self.notes: list[dict] = []
        self.on_stop: Callable[[float], None] = lambda _timeout: None
        self._life = threading.Lock()

    def start(self) -> None:
        pass

    def stop(self, timeout: float) -> None:
        with self._life:
            self.on_stop(timeout)

    def status(self) -> dict:
        with self._life:
            if self.state == "broken":
                raise OSError("no status")
            return {
                "state": self.state,
                "reconnects": 0,
                "last_error": self.error[1],
                "last_error_code": self.error[0],
                "owed": self.owed,
            }

    def warnings(self) -> list[dict]:
        notes, self.notes = self.notes, []
        return notes

    def note(self, code: str, message: str) -> None:
        about = {"block": "L/LLN0$BR$a", "reference": None}
        self.notes.append({"severity": "warning", "code": code, **about, "message": message})


@pytest.fixture
def said(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> Callable[[], list]:
    """The stand-in Station as the MMS client; returns the warnings and errors logged."""
    client = SimpleNamespace(Station=FakeStation, StationStopTimeout=StopTimeout)
    monkeypatch.setattr(station, "client", lambda: client)
    return lambda: [r.getMessage() for r in caplog.records if r.levelno > logging.INFO]


def test_different_warnings_are_each_logged_and_a_station_that_ends_itself_is_an_error(
    said: Callable[[], list], monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [0.0]
    monkeypatch.setattr(station, "time", SimpleNamespace(monotonic=lambda: now[0]))
    ied = MmsStation(ServerConfig("h", name="ied"))
    fake = ied._station
    # Two members of one block: same code, block and reference.
    for message in ("member 1 differs", "member 2 differs", "member 1 differs"):
        fake.note("report_mismatch", message)
    ied.poll()
    now[0] = 61.0
    fake.note("report_mismatch", "member 1 differs")
    fake.state, fake.error = "stopped", ("closed", "the connection was closed")
    ied.poll()
    ied.poll()
    assert said() == [
        "ied: L/LLN0$BR$a: member 1 differs",
        "ied: L/LLN0$BR$a: member 2 differs",
        "ied: acquisition ended on its own (closed): the connection was closed. Restart the "
        "extension to acquire from this server again.",
        "ied: L/LLN0$BR$a: member 1 differs (1 more like it since last logged)",
    ]


def test_the_stop_is_bounded_and_the_log_outlives_a_poll_that_raises(
    said: Callable[[], list], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(station, "_POLL_S", 0.02)
    stations = Stations([ServerConfig("h", name=name) for name in ("broken", "slow", "hung")])
    broken, slow, hung = (s._station for s in stations.all)
    released = threading.Event()

    def times_out(timeout: float) -> None:
        time.sleep(timeout)
        slow.owed = ["L/LLN0$BR$a"]
        slow.note("setting_refused", "its settings are still the extension's")
        raise StopTimeout

    def never_returns(_timeout: float) -> None:
        hung.note("setting_refused", "no answer to the release")
        released.wait(30)

    broken.state, slow.on_stop, hung.on_stop = "broken", times_out, never_returns
    stations.start()
    wait(lambda: len(said()) == 1)
    slow.note("report_mismatch", "member 1 differs")  # the loop still runs, past `broken`
    wait(lambda: len(said()) == 2)
    began = time.monotonic()
    try:
        stations.stop()
        assert time.monotonic() - began < 3.5
    finally:
        released.set()
    assert said() == [
        "broken: its log could not be read (OSError: no status); still trying.",
        "slow: L/LLN0$BR$a: member 1 differs",
        "slow: no orderly stop within 3s (server unreachable or slow); dropped as it was. "
        "Still holding the extension's settings: L/LLN0$BR$a.",
        "slow: L/LLN0$BR$a: its settings are still the extension's",
        "hung: the stop has not returned after 3.2s; left as it is.",
        "hung: L/LLN0$BR$a: no answer to the release",
    ]
