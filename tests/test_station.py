"""The station layer against a test server in process: configuration in, rows
in a trace file out. No agent: each run records to a file of its own.

`data/mms.cid`: logical device IED1LD0. `urcbObj01` reports whole data objects,
`urcbMeas01` a float and a boolean attribute; `brcbTrg01` is a buffered block
with its triggers configured.
"""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import zelos_sdk
from open61850.data import OctetStringData
from open61850.server import IedModel, MmsServer

from zelos_extension_iec61850 import actions
from zelos_extension_iec61850.capture import ConfigError
from zelos_extension_iec61850.station import MmsStation, Stations, parse_servers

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
    """This test server alone starts a block after its newest entry either way.
    The hook makes it a device that sends a client everything it holds unless
    the client names the entry to start after."""
    domain, item = BRCB.split("/")
    named: list[bool] = []

    def hook(_connection: object, name: Any, value: Any) -> None:
        if name.item == f"{item}$EntryID":
            named.append(True)
        elif name.item == f"{item}$RptEna" and value.value:
            if not named:
                server.reports.controls[domain, item].set_attr("EntryID", OctetStringData(bytes(8)))
            named.clear()

    server.write_hooks.insert(0, hook)

    def run(name: str, *, skip: bool) -> list[tuple]:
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
        ied._say(("enable_failed", nope, None), logging.WARNING, "the same again")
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
        wait(lambda: "sends no reports" in caplog.text)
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
    silent = [r for r in caplog.records if "sends no reports" in r.getMessage()]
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
            "logical device L is also read from a",
        ),
    ],
)
def test_bad_server_config_is_refused_by_entry(servers: list, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        parse_servers({"servers": servers})
