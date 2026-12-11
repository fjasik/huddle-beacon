"""Entry point.

python -m beacon run --config node1.toml            # a beacon, by hand
python -m beacon supervise --config beacon.toml     # huddle-node (as root)
python -m beacon keygen --out beacon.key            # prints the public key (hex)
python -m beacon config check beacon.toml           # validate, including against this machine's board
python -m beacon config show beacon.toml            # every effective setting, as JSON
python -m beacon config render settings.json       # the TOML file for these settings ("-": stdin)
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import sys
import tomllib
from pathlib import Path

from beacon import __version__
from beacon.config import Config, ConfigError, render
from beacon.control import system
from beacon.control.supervisor import supervise
from beacon.node import Node
from beacon.records.keys import KeyPair
from beacon.trust.certs import read_key, write_key


async def _run(config: Config) -> None:
    node = Node(config)
    await node.start()
    stopping = asyncio.Event()
    with contextlib.suppress(NotImplementedError):  # no signal handlers on Windows; Ctrl+C still works
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stopping.set)
    try:
        await stopping.wait()
    finally:
        await node.stop()


def keygen(path: Path) -> str:
    # Never replaces a key: its certificates would stop matching.
    if path.exists():
        return read_key(path).pub.hex()
    key = KeyPair.generate()
    write_key(path, key.seed)
    return key.pub.hex()


def _load(source: str) -> Config:
    if source == "-":
        return Config.from_mapping(tomllib.loads(sys.stdin.read()))
    return Config.load(Path(source))


def _config_command(action: str, source: str) -> None:
    if action == "render":
        text = sys.stdin.read() if source == "-" else Path(source).read_text(encoding="utf-8")
        print(render(json.loads(text)), end="")
        return
    config = _load(source)
    if action == "show":
        print(config.model_dump_json(indent=2))
        return
    problems = config.problems_on(system.board_model())
    if problems:
        raise ConfigError("\n".join(problems))
    print(f"{config.name}: {config.node.profile}, ok")


def main() -> None:
    parser = argparse.ArgumentParser(prog="beacon", description="Huddle beacon")
    parser.add_argument("--version", action="version", version=f"huddle-beacon {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run a beacon")
    run.add_argument("--config", type=Path, required=True)
    run.add_argument("-v", "--verbose", action="store_true")
    node = commands.add_parser("supervise", help="huddle-node: run and watch every part of this node")
    node.add_argument("--config", type=Path, required=True)
    make_key = commands.add_parser("keygen", help="make this node's key (once); prints its public key")
    make_key.add_argument("--out", type=Path, required=True)
    config = commands.add_parser("config", help="check, show or render a node's config")
    config.add_argument("action", choices=["check", "show", "render"])
    config.add_argument("source", help="the TOML file (check, show) or the settings as JSON (render); - for stdin")
    args = parser.parse_args()

    try:
        if args.command == "keygen":
            print(keygen(args.out))
        elif args.command == "config":
            _config_command(args.action, args.source)
        elif args.command == "supervise":
            level = Config.load(args.config).logs.level.upper()
            logging.basicConfig(level=level, format="%(name)s %(levelname)s %(message)s")  # journald adds times
            with contextlib.suppress(KeyboardInterrupt):
                asyncio.run(supervise(args.config))
        else:
            beacon = Config.load(args.config)
            logging.basicConfig(
                level=logging.DEBUG if args.verbose else beacon.logs.level.upper(),
                format=f"%(asctime)s {beacon.name} %(levelname)s %(message)s",
                datefmt="%H:%M:%S",
            )
            with contextlib.suppress(KeyboardInterrupt):
                asyncio.run(_run(beacon))
    except ConfigError as err:
        sys.exit(f"config: {err}")


if __name__ == "__main__":
    main()
