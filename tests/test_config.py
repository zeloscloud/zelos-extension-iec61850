"""Config: schema defaults, `parse_interfaces`, and the two agreeing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from zelos_sdk.extensions import load_config

from zelos_extension_iec61850.capture import ConfigError, parse_interfaces
from zelos_extension_iec61850.decode import GooseConfig

from .conftest import REPO_ROOT, SCHEMA_PATH


def load(tmp_path: Path, raw: dict) -> dict:
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(raw))
    return load_config(config_path=config_file, schema_path=SCHEMA_PATH)


class TestSchema:
    def test_empty_config_gets_the_defaults(self, tmp_path: Path):
        config = load(tmp_path, {})
        assert config["interfaces"] == []
        assert config["advanced"] == {
            "remote_devices": [],
            "prefix": "IEC-61850",
            "skip_buffered_reports": True,
            "log_level": "INFO",
        }

    def test_shipped_config_json_validates(self, tmp_path: Path):
        shipped = json.loads((REPO_ROOT / "config.json").read_text())
        assert load(tmp_path, shipped)["advanced"]["prefix"] == "IEC-61850"

    def test_promiscuous_is_not_a_setting(self, tmp_path: Path):
        with pytest.raises(Exception, match="promiscuous"):
            load(tmp_path, {"advanced": {"promiscuous": False}})

    def test_an_empty_prefix_is_refused(self, tmp_path: Path):
        with pytest.raises(Exception, match="prefix: '' should be non-empty"):
            load(tmp_path, {"advanced": {"prefix": ""}})


def device(host: str = "edge-1", *interfaces: dict, **settings) -> dict:
    return {
        "remote_host": host,
        "interfaces": list(interfaces) or [{"interface": "eth0"}],
        **settings,
    }


class TestRemoteDevices:
    def test_remote_devices_alone_are_a_capture_and_an_entrys_scl_reaches_its_interfaces(
        self, tmp_path: Path
    ):
        """Two entries for one host: the SCL is the entry's, not the hostname's."""
        scl = tmp_path / "station.scd"
        scl.write_text("<SCL/>")
        hosts = [
            device("edge-1", {"interface": "eth0"}, {"interface": "eth1"}, scl=str(scl), sudo=True),
            device("edge-1", {"interface": "eth2"}),
        ]
        eth0, eth1, eth2 = parse_interfaces(load(tmp_path, {"advanced": {"remote_devices": hosts}}))
        assert (eth0.name, eth0.label, eth1.name) == ("edge-1-eth0", "edge-1:eth0", "edge-1-eth1")
        assert eth0.goose == eth1.goose == GooseConfig(scl=(str(scl.resolve()),))
        assert (eth1.remote.sudo, eth2.remote.sudo, eth2.goose) == (True, False, GooseConfig())

    @pytest.mark.parametrize("interface", [{"scl": "station.scd"}, {"filter": "not vlan"}])
    def test_a_remote_interface_takes_no_scl_and_no_vlan_filter(self, interface):
        hosts = [device("edge-1", {"interface": "eth0", **interface})]
        with pytest.raises(ConfigError, match="edge-1:eth0"):
            parse_interfaces({"advanced": {"remote_devices": hosts}})

    def test_names_are_sanitized_and_unique_across_local_and_every_host(self):
        hosts = [device("10.0.0.5"), device("edge-2")]
        config = {"interfaces": [{"interface": "eth0"}], "advanced": {"remote_devices": hosts}}
        assert [c.name for c in parse_interfaces(config)] == [
            "eth0",
            "10_0_0_5-eth0",
            "edge-2-eth0",
        ]
        hosts[1]["interfaces"][0]["name"] = "eth0"
        with pytest.raises(ConfigError, match="Duplicate interface name 'eth0'.*'edge-2:eth0'"):
            parse_interfaces(config)

    @pytest.mark.parametrize(
        ("entry", "match"),
        [
            ({"interfaces": [{"interface": "eth0"}]}, "remote_host"),
            ({"remote_host": "edge-1", "interfaces": []}, "lists no interfaces"),
            (device(scl="/nope.scd"), "SCL file not found"),
            (device("edge-1", {"interface": "eth0", "name": "log"}), "reserved"),
        ],
    )
    def test_an_entry_that_cannot_capture_is_refused(self, entry: dict, match: str):
        with pytest.raises(ConfigError, match=match):
            parse_interfaces({"advanced": {"remote_devices": [entry]}})

    def test_the_section_is_the_packages_own_plus_scl_and_leads_advanced(self):
        from zelos_packet.remote_devices import REMOTE_DEVICES_SCHEMA

        advanced = json.loads(SCHEMA_PATH.read_text())["properties"]["advanced"]["properties"]
        assert next(iter(advanced)) == "remote_devices"
        section = advanced["remote_devices"]
        scl = section["items"]["properties"].pop("scl")
        assert section == REMOTE_DEVICES_SCHEMA
        assert scl["ui:widget"] == "file-picker"


class TestParseInterfaces:
    def test_defaults(self):
        [cfg] = parse_interfaces({"interfaces": [{"interface": "eth0"}]})
        assert (cfg.interface, cfg.name) == ("eth0", "eth0")
        assert cfg.goose == GooseConfig()

    def test_vlan_interface_name_is_sanitized(self):
        [cfg] = parse_interfaces({"interfaces": [{"interface": "eth0.100"}]})
        assert (cfg.interface, cfg.name) == ("eth0.100", "eth0_100")

    def test_scl_resolves(self, tmp_path: Path):
        scl = tmp_path / "station.scd"
        scl.write_text("<SCL/>")
        [cfg] = parse_interfaces({"interfaces": [{"interface": "eth0", "scl": str(scl)}]})
        assert cfg.goose == GooseConfig(scl=(str(scl.resolve()),))

    def test_missing_scl_is_a_config_error(self, tmp_path: Path):
        with pytest.raises(ConfigError, match="SCL file not found"):
            parse_interfaces({"interfaces": [{"interface": "eth0", "scl": str(tmp_path / "x")}]})

    @pytest.mark.parametrize(
        ("entry", "match"),
        [
            ({}, "missing 'interface'"),
            ({"interface": "eth0", "name": "a/b"}, "not allowed"),
            ({"interface": "eth0", "name": "log"}, "reserved"),
        ],
    )
    def test_bad_entries_name_the_field(self, entry: dict, match: str):
        with pytest.raises(ConfigError, match=match):
            parse_interfaces({"interfaces": [entry]})

    def test_duplicate_names_are_a_hard_error(self):
        with pytest.raises(ConfigError, match="Duplicate interface name"):
            parse_interfaces({"interfaces": [{"interface": "eth0.1"}, {"interface": "eth0:1"}]})
