"""The zelos-packet seam: the keywords it builds, and how it refuses."""

from __future__ import annotations

import pytest

from zelos_extension_iec61850 import actions, decode, pkg
from zelos_extension_iec61850.capture import (
    CaptureDeniedError,
    CaptureSession,
    InterfaceConfig,
    make_decoder,
    parse_interfaces,
)
from zelos_extension_iec61850.constants import GOOSE_BPF
from zelos_extension_iec61850.decode import GooseConfig
from zelos_extension_iec61850.demo import generate

from .conftest import FakeCapture, FakeSshCapture, needs_real_packet


def _session(goose: GooseConfig = GooseConfig()) -> CaptureSession:
    return CaptureSession(InterfaceConfig("en0", "en0", goose), "GOOSE")


class TestKwargs:
    def test_goose_is_always_on_and_no_scl_is_none(self):
        assert GooseConfig().kwargs() == {"goose": True, "scl": None}

    def test_capture_is_promiscuous_filtered_and_unexcluded(self, fake_packet):
        goose = GooseConfig(scl=("/x.scd",))
        s = _session(goose)
        s.start()
        [capture] = FakeCapture.instances
        assert capture.kwargs["promiscuous"] is True
        assert capture.kwargs["filter"].startswith("ether proto 0x88b8")
        assert capture.kwargs["snaplen"] == 1518
        assert capture.kwargs["exclude_agent_addrs"] == []
        assert capture.kwargs["source_name"] == "GOOSE"
        assert capture.kwargs["name"] == "en0"
        assert goose.kwargs().items() <= capture.kwargs.items()

    def test_decoder_gets_the_same_knobs(self, fake_packet):
        goose = GooseConfig(scl=("/x.scd",))
        ns = object()
        decoder = make_decoder("eth0.100", "SUB1", namespace=ns, goose=goose)
        assert decoder.kwargs["name"] == "eth0_100"
        assert decoder.kwargs["source"].name == "SUB1"
        # Control blocks land on the rows' source: nothing else to pass.
        assert "goose_source" not in decoder.kwargs
        assert goose.kwargs().items() <= decoder.kwargs.items()


def _ssh_session(host: str = "edge-1", **interface) -> CaptureSession:
    entry = {"remote_host": host, "interfaces": [{"interface": "eth0", **interface}]}
    [cfg] = parse_interfaces({"advanced": {"remote_devices": [entry]}})
    return CaptureSession(cfg, "GOOSE")


class TestSshCapture:
    def test_start_status_stop(self, fake_packet, monkeypatch):
        s = _ssh_session(filter="ether src 02:00:00:00:00:a1")
        s.start()
        assert FakeCapture.instances == []
        [capture] = FakeSshCapture.instances
        kwargs = capture.kwargs
        assert (kwargs["host"], kwargs["interface"], kwargs["name"]) == (
            "edge-1",
            "eth0",
            "edge-1-eth0",
        )
        # Only GOOSE crosses the link, narrowed by the host's own filter.
        assert kwargs["filter"] == f"(ether src 02:00:00:00:00:a1) and ({GOOSE_BPF})"
        assert kwargs["snaplen"] == 1518
        # The decode runs in this process, on the one shared source.
        assert kwargs["source"].name == "GOOSE"
        assert GooseConfig().kwargs().items() <= kwargs.items()
        status = s.status()
        assert (status["remote_host"], status["interface"], status["name"]) == (
            "edge-1",
            "eth0",
            "edge-1-eth0",
        )
        assert (status["reconnects"], status["connected"], status["goose_gocbs"]) == (1, True, 2)
        assert status["kernel_drops"] is None and "decode_stall_ms" not in status
        assert len(s.control_blocks()) == 1
        monkeypatch.setattr(actions, "CAPTURES", {s.name: s})
        assert actions.get_status()["status"] == "success"
        capture.connected = False
        result = actions.get_status()
        assert result["status"] == "warning" and s.name in result["message"]
        s.stop()
        assert capture.started and capture.stopped

    def test_a_remote_refusal_is_the_packages_own_text(self, fake_packet):
        with pytest.raises(PermissionError, match="sudo was refused on refused") as raised:
            _ssh_session("refused").start()
        assert not isinstance(raised.value, CaptureDeniedError)

    @needs_real_packet
    def test_ssh_kwargs_bind_to_the_real_constructor(self, monkeypatch):
        import inspect

        import zelos_packet

        from zelos_extension_iec61850 import capture as capture_mod

        monkeypatch.setattr(capture_mod, "make_trace_source", lambda _name: None)
        inspect.signature(zelos_packet.SshPacketCapture).bind(**_ssh_session().ssh_kwargs())
        assert set(capture_mod.SSH_STATS_FIELDS) == set(
            zelos_packet.SshCaptureStats.__dataclass_fields__
        )


_TRIP_SCL = """<SCL xmlns="http://www.iec.ch/61850/2003/SCL"><IED name="P1Q1"><AccessPoint name="A">
<Server><LDevice inst="BCU"><LN0 lnClass="LLN0" inst="" lnType="x"><DataSet name="dsTrip">
<FCDA ldInst="BCU" lnClass="XCBR" lnInst="1" doName="Pos" daName="stVal" fc="ST"/>
<FCDA ldInst="BCU" lnClass="XCBR" lnInst="1" doName="Pos" daName="q" fc="ST"/>
</DataSet><GSEControl name="gcbTrip" datSet="dsTrip" appID="P1Q1BCU_Trip"/></LN0>
</LDevice></Server></AccessPoint></IED></SCL>"""


@needs_real_packet
def test_remote_captures_seeing_one_control_block_need_the_same_scl(tmp_path):
    """Remote captures decode in this process and share each control block's
    event: the second to describe it differently fails, naming the event."""
    import zelos_packet
    import zelos_sdk

    scl = tmp_path / "trip.cid"
    scl.write_text(_TRIP_SCL)
    namespace = zelos_sdk.TraceNamespace("test")  # its own: nothing reaches an agent
    source = zelos_sdk.TraceSource("IEC-61850", namespace=namespace)
    named, plain = (
        zelos_packet.PacketDecoder(name=name, source=source, **goose.kwargs())
        for name, goose in (("edge-1", GooseConfig(scl=(str(scl),))), ("edge-2", GooseConfig()))
    )
    _, frame = generate.demo_frames()[0]  # gcbTrip's first
    named.decode_frame(frame, 1, generate.T0_US * 1000, len(frame))
    assert named.goose_control_blocks()[0]["members"][0]["name"] == "XCBR1_Pos_stVal"
    with pytest.raises(RuntimeError, match="P1Q1BCU/LLN0/GO/gcbTrip.*different columns"):
        plain.decode_frame(frame, 1, generate.T0_US * 1000, len(frame))


class TestRequire:
    def test_a_capture_without_control_blocks_is_refused(self, fake_packet, monkeypatch):
        monkeypatch.delattr(fake_packet.PacketCapture, "goose_control_blocks")
        with pytest.raises(RuntimeError, match="needs zelos-packet>="):
            decode.require()

    def test_a_package_without_the_decoder_is_refused_by_version(self, fake_packet, monkeypatch):
        monkeypatch.delattr(fake_packet.PacketDecoder, "goose_control_blocks")
        monkeypatch.setattr(decode, "installed_version", lambda: "0.0.4")
        with pytest.raises(RuntimeError, match=r"needs zelos-packet>=0\.0\.5; installed 0\.0\.4"):
            decode.require()

    def test_a_missing_package_is_its_own_message(self, monkeypatch):
        monkeypatch.setattr(pkg, "available", lambda: False)
        monkeypatch.setattr(pkg, "skip_reason", lambda: "zelos-packet is not installed")
        with pytest.raises(RuntimeError, match="not installed"):
            decode.require()

    def test_session_start_refuses_before_constructing(self, fake_packet, monkeypatch):
        monkeypatch.delattr(fake_packet.PacketDecoder, "goose_control_blocks")
        with pytest.raises(RuntimeError, match="GOOSE decode needs"):
            _session().start()
        assert FakeCapture.instances == []


class TestCounters:
    def test_absent_counters_read_zero(self, fake_packet):
        s = _session()
        s.start()
        status = s.status()
        assert status["goose_stnum_gaps"] == 1
        assert set(decode.COUNTERS) <= set(status)


@needs_real_packet
def test_released_kwargs_bind_to_the_real_constructor():
    """Everything but the proposed GOOSE keywords binds to the installed wheel,
    so the proposal is the only gap between this extension and a release."""
    import zelos_packet
    import zelos_sdk

    if not zelos_sdk.initialized():
        zelos_sdk.init(name="goose_test")
    proposed = set(GooseConfig().kwargs()) | {"filter"}
    kwargs = {k: v for k, v in _session().capture_kwargs().items() if k not in proposed}
    try:
        zelos_packet.PacketCapture(**kwargs)
    except TypeError as exc:  # keyword drift - the thing this guards
        pytest.fail(f"capture_kwargs() no longer binds to PacketCapture: {exc}")
    except Exception:
        pass  # CapturePermissionError / InterfaceNotFoundError are fine here
