import tomllib
from pathlib import Path
from typing import Any

import pytest

from beacon.config import Band, Config, ConfigError, Profile, UwbRole, render

ZERO = "Raspberry Pi Zero 2 W Rev 1.0"


def node(profile: str, node_id: int, **sections: Any) -> dict[str, Any]:
    return {"node": {"profile": profile, "id": node_id, "venue_id": 5}, **sections}


REFERENCE = node("reference", 1, uwb={"responders": ["00:a2", "00:a4"]}, control={"nodes": [2, 4]})


def test_each_node_gets_its_own_ports_and_uwb_address_from_its_id() -> None:
    config = Config.from_mapping(node("full", 3))
    assert (config.beacon.port, config.beacon.dev_port, config.beacon.phone_port) == (8443, 8543, 8643)
    assert (config.control.api_port, config.uwb.mac, config.name) == (8453, "00:a3", "beacon-3")


def test_the_light_profile_drops_bluetooth_and_the_beacon_and_drives_the_board_over_usb() -> None:
    config = Config.from_mapping(node("light", 4))
    assert not config.ble.enabled and not config.beacon.enabled
    assert config.uwb.over_usb and config.uwb.role is UwbRole.RESPONDER
    assert config.model_dump()["uwb"]["over_usb"]  # Ansible reads it from `config show`


def test_the_reference_profile_is_the_uwb_initiator_and_time_reference() -> None:
    config = Config.from_mapping(REFERENCE)
    assert config.is_reference and config.uwb.role is UwbRole.INITIATOR and config.uwb.time_reference
    assert config.uwb.start_delay_s == 30.0


def test_the_file_overrides_the_profile_which_overrides_the_defaults() -> None:
    config = Config.from_mapping(node("light", 4, uwb={"port": "/dev/uci0"}, wifi={"channel": 11}))
    assert config.uwb.port == "/dev/uci0" and not config.uwb.over_usb
    assert config.wifi.channel == 11 and config.wifi.band is Band.GHZ_2_4


def test_a_nested_table_overrides_only_what_it_names() -> None:
    session = Config.from_mapping(node("full", 2, uwb={"session": {"channel": 5}})).uwb.session
    assert (session.channel, session.id, session.preamble_index) == (5, 42, 10)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (node("full", 2, wifi={"enbled": False}), "wifi.enbled: Extra inputs are not permitted"),
        (node("full", 2, wifi={"band": "5"}), "channel 6 is not a 5 GHz channel"),
        (node("full", 2, wifi={"band": "5", "channel": 52}), "use one of 36, 40, 44, 48"),
        (node("reference", 2), "the reference profile belongs to node control.main_id (1)"),
        (node("full", 1), "the reference profile belongs to node control.main_id (1)"),
        (node("light", 4, ble={"enabled": True}), "ble needs the beacon"),
        (node("reference", 1), "an initiator needs responders"),
        (node("full", 2, uwb={"time_reference": True}), "only the initiator can be the time reference"),
        (node("full", 2, control={"nodes": [2, 3]}), "control.nodes lists the other nodes"),
        (node("full", 2, uwb={"mac": "a2"}), "uwb.mac: String should match pattern"),
        ({"node": {"id": 2}}, "node.venue_id: Field required"),
        ({**node("full", 2), "version": 2}, "version: Input should be 1"),
    ],
)
def test_a_bad_config_is_refused_with_the_setting_named(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(ConfigError, match=message.replace("(", r"\(").replace(")", r"\)")):
        Config.from_mapping(raw)


def test_relative_paths_are_beside_the_config_file(tmp_path: Path) -> None:
    path = tmp_path / "node.toml"
    path.write_text(render(node("full", 2, beacon={"data_dir": "data"}, trust={"key_file": "k"})), encoding="utf-8")
    config = Config.load(path)
    assert config.beacon.data_dir == tmp_path / "data" and config.trust.key_file == tmp_path / "k"
    assert config.trust.ca_file.as_posix().endswith("/etc/huddle-beacon/venue-ca.crt")


def test_a_rendered_file_shows_every_default_commented_and_loads_back_the_same(tmp_path: Path) -> None:
    raw = {**REFERENCE, "wifi": {"band": "5", "channel": 36}}
    text = render(raw)
    assert '#band = "2.4"\nband = "5"' in text and '#mac = "00:a1"' in text and "[uwb.session]" in text
    assert Config.from_mapping(tomllib.loads(text)) == Config.from_mapping(raw)
    assert "\nmac =" not in text  # left at its default, so only shown commented


def test_rendering_refuses_settings_that_would_not_load() -> None:
    with pytest.raises(ConfigError):
        render(node("full", 2, wifi={"band": "5"}))


def test_a_zero_cannot_use_5_ghz() -> None:
    five = Config.from_mapping(node("light", 4, wifi={"band": "5", "channel": 36}))
    assert five.problems_on(ZERO) and not five.problems_on("Raspberry Pi 4 Model B Rev 1.5")
    assert not Config.from_mapping(node("light", 4)).problems_on(ZERO)


def test_other_nodes_are_on_the_field_network_or_else_on_this_machine() -> None:
    assert Config.from_mapping(node("full", 2)).address_of(4) == "10.42.0.4"
    assert Config.from_mapping(node("full", 2, wifi={"enabled": False})).address_of(4) == "127.0.0.1"


def test_every_profile_has_a_preset() -> None:
    assert {p.value for p in Profile} == {"reference", "full", "light"}
