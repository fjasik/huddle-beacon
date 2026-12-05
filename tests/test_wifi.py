import subprocess
from pathlib import Path

import pytest

from beacon import wifi
from beacon.config import Config, render
from beacon.wifi import KEYFILE, Role, WifiConfig
from tests.test_deploy import load_tool

PSK = "pingwin-abcd-efgh-jkmn"


def field(tmp_path: Path, role: Role, beacon_id: int) -> WifiConfig:
    psk_file = tmp_path / "wifi.psk"
    psk_file.write_text(PSK + "\n", encoding="utf-8")
    raw = {"role": role.value, "ssid": "huddle field", "psk_file": "wifi.psk"}
    return WifiConfig.from_toml(raw, tmp_path, beacon_id)


class FakeShell:
    """Records commands; answers like a Pi whose Wi-Fi country is `country` and with no trial pending."""

    def __init__(self, country: str = "ES") -> None:
        self.country = country
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str]) -> str:
        self.commands.append(command)
        if command[:3] == ["raspi-config", "nonint", "get_wifi_country"]:
            return self.country
        if command[:2] == ["systemctl", "is-active"] or command[:2] == ["systemctl", "reset-failed"]:
            raise subprocess.CalledProcessError(3, command)
        return ""

    def ran(self, *start: str) -> bool:
        return any(c[: len(start)] == list(start) for c in self.commands)


def test_the_host_hides_its_network_on_5_ghz_and_hands_out_addresses(tmp_path: Path) -> None:
    text = wifi.keyfile(field(tmp_path, Role.AP, 1), PSK)
    for line in ("mode=ap", "ssid=huddle field", "hidden=true", "band=a", "channel=36", "method=shared"):
        assert line in text.splitlines()
    assert "address1=10.42.0.1/24" in text and f"psk={PSK}" in text and "autoconnect-priority=100" in text


def test_a_client_joins_with_its_own_fixed_address_and_any_channel(tmp_path: Path) -> None:
    text = wifi.keyfile(field(tmp_path, Role.CLIENT, 3), PSK)
    assert "mode=infrastructure" in text and "method=manual" in text and "address1=10.42.0.3/24" in text
    assert "band=" not in text and "channel=" not in text
    assert "never-default=true" in text  # a wired Pi keeps its own route out


def test_a_bad_password_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        wifi.keyfile(field(tmp_path, Role.AP, 1), "short")


def test_the_wifi_table_loads_with_the_beacons_field_address(tmp_path: Path) -> None:
    path = tmp_path / "beacon.toml"
    values = {
        "beacon_id": 2,
        "venue_id": 5,
        "port": 8442,
        "data_dir": "d",
        "key_file": "k",
        "cert_file": "c",
        "compact_cert_file": "cc",
        "ca_file": "ca",
        "venue_pub_file": "v",
        "wifi": {"role": "client", "ssid": "huddle field", "psk_file": "wifi.psk", "country": "ES"},
    }
    path.write_text(render(values), encoding="utf-8")
    config = Config.load(path)
    assert config.wifi is not None
    assert (config.wifi.role, config.wifi.address, config.wifi.band) == (Role.CLIENT, "10.42.0.2/24", "a")
    assert config.wifi.psk_file == tmp_path / "wifi.psk"


def test_apply_sets_the_country_writes_the_profile_and_brings_it_up(tmp_path: Path) -> None:
    shell = FakeShell(country="")
    done = wifi.apply(field(tmp_path, Role.AP, 1), trial_s=300, run=shell, root=tmp_path)
    path = tmp_path / KEYFILE.relative_to("/")
    assert f"psk={PSK}" in path.read_text(encoding="utf-8")
    assert shell.ran("raspi-config", "nonint", "do_wifi_country", "ES")
    assert shell.ran("nmcli", "connection", "reload")
    assert shell.ran("systemd-run", "--unit=huddle-wifi-revert", "--on-active=300")
    assert shell.commands[-1] == ["nmcli", "connection", "up", "huddle-field"]
    assert len(done) == 4


def test_apply_again_leaves_an_unchanged_profile_alone(tmp_path: Path) -> None:
    config = field(tmp_path, Role.CLIENT, 2)
    wifi.apply(config, run=FakeShell(), root=tmp_path)
    shell = FakeShell()
    assert wifi.apply(config, run=shell, root=tmp_path) == ["huddle-field up"]
    assert not shell.ran("nmcli", "connection", "reload") and not shell.ran("systemd-run")


def test_confirm_with_no_trial_pending_says_so() -> None:
    assert wifi.confirm(run=FakeShell()) is False


def test_the_field_password_is_made_once_and_typeable(tmp_path: Path) -> None:
    provision = load_tool("provision")
    path = tmp_path / "field-wifi.psk"
    psk = provision.field_psk(path)
    assert psk.startswith("pingwin-") and len(psk) == len("pingwin-") + 14
    assert not set(psk.removeprefix("pingwin-")) & set("01ilo")
    assert provision.field_psk(path) == psk


def test_a_field_beacon_advertises_its_field_address(tmp_path: Path) -> None:
    provision = load_tool("provision")
    values = provision.beacon_config(3, 5, "192.168.0.69", [], False, True, "client")
    assert values["advertise_url"] == "https://10.42.0.3:8443"
    assert values["wifi"]["role"] == "client"


class FieldShell(FakeShell):
    """A Pi on `connected` (a profile name) that hears `heard` once a scan has reported."""

    def __init__(self, connected: str, heard: list[str]) -> None:
        super().__init__()
        self.connected = connected
        self.heard = heard

    def __call__(self, command: list[str]) -> str:
        if command[:4] == ["nmcli", "-t", "-f", "DEVICE,CONNECTION"]:
            super().__call__(command)
            return f"wlan0:{self.connected}\nlo:lo"
        if command[:4] == ["nmcli", "-t", "-f", "SSID"]:
            super().__call__(command)
            return "\n".join(self.heard)
        return super().__call__(command)


def test_ensure_moves_a_client_off_a_home_network_when_the_field_network_is_heard(tmp_path: Path) -> None:
    shell = FieldShell("vodafone", ["vodafone", "huddle field"])
    assert wifi.ensure(field(tmp_path, Role.CLIENT, 2), run=shell, sleep=lambda _: None) == "joined the field network"
    assert shell.ran("nmcli", "device", "wifi", "rescan", "ssid", "huddle field")
    assert shell.commands[-1] == ["nmcli", "connection", "up", "huddle-field"]


def test_ensure_keeps_the_home_network_when_the_field_network_is_out_of_range(tmp_path: Path) -> None:
    shell = FieldShell("vodafone", ["vodafone"])
    assert wifi.ensure(field(tmp_path, Role.CLIENT, 2), run=shell, sleep=lambda _: None) == "field network not in range"
    assert not shell.ran("nmcli", "connection", "up")


def test_ensure_does_nothing_on_the_field_network(tmp_path: Path) -> None:
    shell = FieldShell("huddle-field", [])
    assert wifi.ensure(field(tmp_path, Role.CLIENT, 3), run=shell) == "on the field network"
    assert len(shell.commands) == 1


def test_ensure_restarts_a_host_that_stopped_hosting(tmp_path: Path) -> None:
    shell = FieldShell("", [])
    assert wifi.ensure(field(tmp_path, Role.AP, 1), run=shell) == "field network restarted"
    assert shell.commands[-1] == ["nmcli", "connection", "up", "huddle-field"]
