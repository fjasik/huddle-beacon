"""Put a beacon on a Raspberry Pi over SSH. Runs on the operator's machine, which holds the venue key.

    python tools/provision.py 3 qorvo-pi-3 --install --peer https://192.168.0.100:8441
    python tools/provision.py 3 qorvo-pi-3 --dry-run        # print every command; nothing runs on the Pi
    python tools/provision.py 3 qorvo-pi-3                  # new certificates and config only (code already there)
    python tools/provision.py 3 qorvo-pi-3 --install --skip-service-setup   # no systemd service; run it by hand
    python tools/provision.py 3 qorvo-pi-3 --install --node  # huddle-node: beacon, Wi-Fi, anchor, checked (port 8500)
    python tools/provision.py 3 qorvo-pi-3 --ble            # phones over Bluetooth LE too
    python tools/provision.py 1 qorvo-pi-1 --wifi ap        # host the field network (others: --wifi client)

1. --install: copy the committed code (git archive HEAD) and deploy/ to the Pi and run deploy/install.sh.
2. Make the beacon's key on the Pi. Only its public half comes back; the key never leaves the Pi.
3. Issue its certificates with the venue key (--venue-dir) for the Pi's address.
4. Write its config: ports 844N/854N/864N for beacon N, peers and phones from the network.
5. Copy certificates, config and the venue's public files to /etc/huddle-beacon, restart the service, show /status
   (with --skip-service-setup: print the command that runs the beacon in a terminal instead).

--wifi: the beacon gets a [wifi] table and the field network's password (made once, kept in data/field-wifi.psk), and
advertises its field address (10.42.0.N). Bring the network up on the Pi with `beacon wifi` (see beacon/wifi.py).

What goes to the Pi is also kept in data/provision/beacon-N/. Needs key login over SSH and sudo without a password
(the Pi OS default for the first user).
"""

from __future__ import annotations

import argparse
import secrets
import shlex
import socket
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

from beacon.config import hash_pin, ports, render
from beacon.trust.certs import Role
from beacon.trust.provision import issue, load_venue
from beacon.wifi import field_address

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"
STAGING = ROOT / "data" / "provision"

SERVICE = "huddle-beacon"
NODE = "huddle-node"
APP = PurePosixPath("/opt/huddle-beacon")
CONF = PurePosixPath("/etc/huddle-beacon")
DATA = PurePosixPath("/var/lib/huddle-beacon")
PYTHON = APP / "venv" / "bin" / "python"
UPLOAD = PurePosixPath("/tmp/huddle-provision")
MANUAL_RUN = f"sudo -u {SERVICE} {PYTHON} -m beacon run --config {CONF / 'beacon.toml'}"
PI_FILES = ("beacon.toml", "beacon.crt", "beacon.cert", "venue-ca.crt", "venue.pub")
FIELD_SSID = "huddle field"
FIELD_PSK = ROOT / "data" / "field-wifi.psk"
PSK_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"
"""no 0/o, 1/l/i: it is typed on a phone"""


def field_psk(path: Path = FIELD_PSK) -> str:
    """The field network's password: made once ("pingwin-" and 12 random characters, about 59 bits), then reused."""
    if not path.exists():
        groups = ("".join(secrets.choice(PSK_ALPHABET) for _ in range(4)) for _ in range(3))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("pingwin-" + "-".join(groups) + "\n", encoding="utf-8")
    return path.read_text(encoding="utf-8").strip()


class Pi:
    """Runs commands on the Pi, printing each one first. In a dry run it only prints."""

    def __init__(self, host: str, dry_run: bool) -> None:
        self.host = host
        self.dry_run = dry_run

    def run(self, command: str, capture: bool = False) -> str:
        print(f"[{self.host}] $ {command}", flush=True)
        if self.dry_run:
            return ""
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", self.host, command], check=True, text=True, capture_output=capture
        )
        return result.stdout.strip() if capture else ""

    def copy(self, files: list[Path], remote_dir: PurePosixPath) -> None:
        print(f"[{self.host}] copy {', '.join(f.name for f in files)} -> {remote_dir}", flush=True)
        if not self.dry_run:
            subprocess.run(
                ["scp", "-q", "-o", "BatchMode=yes", *map(str, files), f"{self.host}:{remote_dir}/"], check=True
            )


def address_of(host: str) -> str:
    """The IP address an SSH alias points at, from this machine's SSH config."""
    settings = subprocess.run(["ssh", "-G", host], check=True, text=True, capture_output=True).stdout
    name = next(line.split()[1] for line in settings.splitlines() if line.startswith("hostname "))
    return socket.gethostbyname(name)


def beacon_config(
    beacon_id: int, venue_id: int, address: str, peers: list[str], mdns: bool, ble: bool = False, wifi: str = ""
) -> dict[str, object]:
    beacon_ports = ports(beacon_id)
    if wifi:
        address = field_address(beacon_id)
    config: dict[str, object] = {
        "beacon_id": beacon_id,
        "venue_id": venue_id,
        **beacon_ports,
        "phone_host": "0.0.0.0",
        "host": "0.0.0.0",
        "advertise_url": f"https://{address}:{beacon_ports['port']}",
        "data_dir": str(DATA),
        "peers": peers,
        "key_file": str(CONF / "beacon.key"),
        "cert_file": str(CONF / "beacon.crt"),
        "compact_cert_file": str(CONF / "beacon.cert"),
        "ca_file": str(CONF / "venue-ca.crt"),
        "venue_pub_file": str(CONF / "venue.pub"),
        "mdns": mdns,
        "ble": ble,
    }
    if wifi:
        config["wifi"] = {"role": wifi, "ssid": FIELD_SSID, "psk_file": str(CONF / "wifi.psk"), "country": "ES"}
    return config


WHEELS = ROOT / "data" / "wheels"  # the Pi's dependencies, built for it here (arm64, Python 3.11)
DEBS = ROOT / "data" / "debs"  # chrony_*.deb, fetched once by a Pi with internet: apt-get download chrony
PIN_FILE = ROOT / "data" / "control-pin.txt"
PI_PLATFORMS = ("manylinux_2_17_aarch64", "manylinux2014_aarch64", "manylinux_2_28_aarch64")


def control_pin() -> str:
    """The panel's PIN for actions, made once (6 digits) and kept in data/control-pin.txt. The Pis get only its hash."""
    if not PIN_FILE.exists():
        PIN_FILE.parent.mkdir(parents=True, exist_ok=True)
        PIN_FILE.write_text(f"{secrets.randbelow(10**6):06d}\n", encoding="utf-8")
        print(f"new panel PIN: {PIN_FILE.read_text(encoding='utf-8').strip()} (kept in {PIN_FILE})")
    return PIN_FILE.read_text(encoding="utf-8").strip()


def control_table(main_id: int) -> dict[str, object]:
    return {"main_id": main_id, "pin_hash": hash_pin(control_pin())}


def build_wheelhouse() -> list[Path]:
    """Every dependency (with [ble]) as a wheel for the Pi, so it installs with no internet."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    needs = [*project["dependencies"], *project["optional-dependencies"]["ble"]]
    platforms = [arg for p in PI_PLATFORMS for arg in ("--platform", p)]
    download = [sys.executable, "-m", "pip", "download", "--quiet", "--only-binary=:all:", *platforms]
    download += ["--python-version", "3.11", "--implementation", "cp", "--abi", "cp311", "-d", str(WHEELS), *needs]
    subprocess.run(download, check=True)
    return sorted(WHEELS.glob("*.whl"))


def build_package(out_dir: Path) -> Path:
    """The committed code as a wheel, built here: the Pi installs it without building anything, so with no internet
    too (a beacon on the field network has none). Uncommitted changes are left out."""
    if subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, text=True, capture_output=True).stdout.strip():
        print("note: uncommitted changes are not deployed (git archive HEAD)")
    for old in out_dir.glob("*.whl"):
        old.unlink()
    source = out_dir / "huddle-beacon.tar.gz"
    archive = ["git", "archive", "--format=tar.gz", "--prefix=huddle-beacon/", "-o", str(source), "HEAD"]
    subprocess.run(archive, cwd=ROOT, check=True)
    wheel = [sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps", "--wheel-dir", str(out_dir), str(source)]
    subprocess.run(wheel, check=True)
    source.unlink()
    return next(out_dir.glob("*.whl"))


def install(pi: Pi, staging: Path, flag: str) -> None:
    """flag: "" (the huddle-beacon service), "--node" (huddle-node) or "--no-service"."""
    package = build_package(staging)
    pi.run(f"rm -rf {UPLOAD} && mkdir -p {UPLOAD}")
    units = [DEPLOY / f"{unit}.service" for unit in (SERVICE, NODE)]
    extras = [*build_wheelhouse(), *sorted(DEBS.glob("chrony_*.deb"))]
    pi.copy([package, DEPLOY / "install.sh", *units, *extras], UPLOAD)
    pi.run(f"sudo -n bash {UPLOAD}/install.sh {UPLOAD}/{package.name} {flag}".rstrip())


def make_key(pi: Pi) -> str:
    key = CONF / "beacon.key"
    return pi.run(
        f"sudo -n {PYTHON} -m beacon keygen --out {key} && sudo -n chown {SERVICE}:{SERVICE} {key}", capture=True
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("id", type=int, help="beacon ID, unique in the venue")
    parser.add_argument("host", help="SSH host of the Pi (an alias from ~/.ssh/config works)")
    parser.add_argument("--address", help="the Pi's IP address (default: what the SSH host resolves to)")
    parser.add_argument("--peer", action="append", default=[], help="peer URL to start from, e.g. https://IP:8441")
    parser.add_argument("--mdns", action="store_true", help="also find other beacons by mDNS")
    parser.add_argument("--ble", action="store_true", help="phones over Bluetooth LE (L2CAP) as well as WebSocket")
    parser.add_argument("--wifi", choices=["ap", "client"], help="host (ap) or join (client) the field network")
    parser.add_argument("--venue-dir", type=Path, default=ROOT / "data" / "local" / "venue")
    parser.add_argument("--days", type=int, default=182, help="certificates expire after this many days")
    parser.add_argument("--main", type=int, default=1, help="the main node's beacon ID (collects, serves the panel)")
    parser.add_argument(
        "--code-only",
        action="store_true",
        help="upgrade the code (and add a missing [control] table); keys, certificates and config stay",
    )
    parser.add_argument("--install", action="store_true", help="install or upgrade the code first")
    parser.add_argument(
        "--skip-service-setup", action="store_true", help="no systemd service: prints the command to run it by hand"
    )
    parser.add_argument("--node", action="store_true", help="run it under huddle-node (with --wifi and [uwb] parts)")
    parser.add_argument("--dry-run", action="store_true", help="print the commands, run nothing on the Pi")
    args = parser.parse_args()

    venue = load_venue(args.venue_dir)
    address = args.address or address_of(args.host)
    staging = STAGING / f"beacon-{args.id}"
    staging.mkdir(parents=True, exist_ok=True)
    pi = Pi(args.host, args.dry_run)
    print(f"beacon-{args.id} of venue {venue.venue_id} on {args.host} ({address})")

    if args.code_only:
        install(pi, staging, "--node")
        control = shlex.quote(render({"control": control_table(args.main)}))
        toml = f"{CONF}/beacon.toml"
        pi.run(f"sudo -n grep -q '^\\[control\\]' {toml} || printf '%s' {control} | sudo -n tee -a {toml} >/dev/null")
        pi.run(f"sudo -n systemctl restart {NODE} && sleep 5 && systemctl is-active {NODE}")
        return

    if args.install:
        install(pi, staging, "--no-service" if args.skip_service_setup else "--node" if args.node else "")

    pub = make_key(pi)
    if pub:
        hosts = [address, field_address(args.id)] if args.wifi else [address]
        issue(venue, Role.BEACON, args.id, bytes.fromhex(pub), staging, hosts, args.days)
        print(f"issued beacon-{args.id} for key {pub}")
    else:
        print(f"(dry run: certificates would be issued here for the key the Pi prints, for {address})")
    (staging / "venue-ca.crt").write_bytes(venue.ca_file.read_bytes())
    (staging / "venue.pub").write_bytes(venue.pub_file.read_bytes())
    config = beacon_config(args.id, venue.venue_id, address, args.peer, args.mdns, args.ble, args.wifi or "")
    if args.node:
        config["control"] = control_table(args.main)
    (staging / "beacon.toml").write_text(render(config), encoding="utf-8", newline="\n")
    pi_files = list(PI_FILES)
    if args.wifi:
        (staging / "wifi.psk").write_text(field_psk() + "\n", encoding="utf-8", newline="\n")
        pi_files.append("wifi.psk")
    print(f"staged in {staging}")

    pi.run(f"rm -rf {UPLOAD} && mkdir -p {UPLOAD}")
    pi.copy([staging / name for name in pi_files], UPLOAD)
    files = " ".join(str(UPLOAD / name) for name in pi_files)
    pi.run(f"sudo -n install -o root -g {SERVICE} -m 640 {files} {CONF}/ && rm -rf {UPLOAD}")
    status_url = f"http://127.0.0.1:{config['dev_port']}/status"
    if args.node:
        pi.run(f"sudo -n systemctl restart {NODE}")
        node_url = "http://127.0.0.1:8500/api/overview"
        pi.run(f"sleep 5; systemctl is-active {NODE} && curl -fsS {shlex.quote(node_url)}")
    elif args.skip_service_setup:
        print(f"no service; run it in a terminal on the Pi (Ctrl+C stops it):\n  {MANUAL_RUN}")
        print(f"then, on the Pi: curl -s {status_url}")
    else:
        pi.run(f"sudo -n systemctl restart {SERVICE}")
        pi.run(f"sleep 3; systemctl is-active {SERVICE} && curl -fsS {shlex.quote(status_url)}")
    print(f"phones: ws://{address}:{config['phone_port']}/  peers: {config['advertise_url']}")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as err:
        print(f"error: {err}", file=sys.stderr)
        sys.exit(1)
