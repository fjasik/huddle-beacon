"""Entry point.

python -m beacon run --config node1.toml
python -m beacon keygen --out /etc/huddle-beacon/beacon.key   # once per beacon; prints the public key (hex)
python -m beacon wifi --config beacon.toml [--trial 300]     # as root: join or host the field network ([wifi])
python -m beacon wifi --confirm                              # keep it (cancel the trial's undo)
python -m beacon wifi --config beacon.toml --ensure          # move onto it if it is in range (every minute)
python -m beacon supervise --config beacon.toml              # as root: huddle-node, runs and watches everything
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
from pathlib import Path

from beacon import __version__, wifi
from beacon.config import Config
from beacon.control.supervisor import supervise
from beacon.node import Node
from beacon.records.keys import KeyPair
from beacon.trust.certs import read_key, write_key


async def _run(config: Config) -> None:
    node = Node(config)
    await node.start()
    stopping = asyncio.Event()
    with contextlib.suppress(NotImplementedError):  # no signal handlers on Windows; Ctrl+C still works
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)  # systemd's stop
    try:
        await stopping.wait()  # until SIGTERM or Ctrl+C
    finally:
        await node.stop()


def keygen(path: Path) -> str:
    """Make this beacon's key, unless there already is one. Either way, its public half: the operator certifies it."""
    if path.exists():
        return read_key(path).pub.hex()
    key = KeyPair.generate()
    write_key(path, key.seed)
    return key.pub.hex()


def _wifi(path: Path | None, trial_s: int | None, keep: bool, check: bool) -> None:
    if keep:
        print("kept" if wifi.confirm() else "nothing to confirm (no trial pending)")
        return
    if path is None:
        raise SystemExit("wifi: give --config (or --confirm)")
    config = Config.load(path)
    if config.wifi is None:
        raise SystemExit(f"wifi: {path} has no [wifi] table")
    if check:
        print(wifi.ensure(config.wifi))
        return
    for line in wifi.apply(config.wifi, trial_s):
        print(line)


def main() -> None:
    parser = argparse.ArgumentParser(prog="beacon", description="Huddle beacon")
    parser.add_argument("--version", action="version", version=f"huddle-beacon {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run a beacon node")
    run.add_argument("--config", type=Path, required=True)
    run.add_argument("-v", "--verbose", action="store_true")
    make_key = commands.add_parser("keygen", help="make this beacon's key (once); prints its public key")
    make_key.add_argument("--out", type=Path, required=True)
    field = commands.add_parser("wifi", help="join or host the field network (as root)")
    field.add_argument("--config", type=Path)
    field.add_argument("--trial", type=int, metavar="S", help="undo it after S seconds unless confirmed")
    field.add_argument("--confirm", action="store_true", help="keep the change: cancel a trial's undo")
    field.add_argument("--ensure", action="store_true", help="move onto the field network if it is in range")
    node = commands.add_parser("supervise", help="huddle-node: run and watch Bluetooth, Wi-Fi, beacon, anchor")
    node.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "keygen":
        print(keygen(args.out))
        return
    if args.command == "supervise":
        logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")  # journald adds times
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(supervise(args.config))
        return
    if args.command == "wifi":
        _wifi(args.config, args.trial, args.confirm, args.ensure)
        return

    config = Config.load(args.config)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format=f"%(asctime)s {config.name} %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_run(config))


if __name__ == "__main__":
    main()
