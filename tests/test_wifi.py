from beacon import wifi
from beacon.config import WifiSection

FIELD = WifiSection()


class FieldShell:
    """Answers nmcli like a Pi whose Wi-Fi is on `connected` and hears `heard`."""

    def __init__(self, connected: str, heard: list[str]) -> None:
        self.connected = connected
        self.heard = heard
        self.commands: list[list[str]] = []

    def __call__(self, command: list[str]) -> str:
        self.commands.append(command)
        if command[:4] == ["nmcli", "-t", "-f", "DEVICE,CONNECTION"]:
            return f"wlan0:{self.connected}\nlo:lo"
        if command[:4] == ["nmcli", "-t", "-f", "SSID"]:
            return "\n".join(self.heard)
        return ""

    def ran(self, *start: str) -> bool:
        return any(c[: len(start)] == list(start) for c in self.commands)


def test_a_client_leaves_a_home_network_when_the_field_network_is_heard() -> None:
    shell = FieldShell("vodafoneE4BE", ["vodafoneE4BE", "huddle field"])
    assert wifi.ensure(FIELD, hosting=False, run=shell, sleep=lambda _: None) == "joined the field network"
    assert shell.ran("nmcli", "device", "wifi", "rescan", "ssid", "huddle field")
    assert shell.commands[-1] == ["nmcli", "connection", "up", "huddle-field"]


def test_a_client_keeps_the_home_network_while_the_field_network_is_out_of_range() -> None:
    shell = FieldShell("vodafoneE4BE", ["vodafoneE4BE"])
    assert wifi.ensure(FIELD, hosting=False, run=shell, sleep=lambda _: None) == "field network not in range"
    assert not shell.ran("nmcli", "connection", "up")


def test_nothing_happens_on_the_field_network() -> None:
    shell = FieldShell("huddle-field", [])
    assert wifi.ensure(FIELD, hosting=False, run=shell) == "on the field network"
    assert len(shell.commands) == 1


def test_a_host_that_stopped_hosting_starts_again() -> None:
    shell = FieldShell("", [])
    assert wifi.ensure(FIELD, hosting=True, run=shell) == "field network restarted"
    assert shell.commands[-1] == ["nmcli", "connection", "up", "huddle-field"]
