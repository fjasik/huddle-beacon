"""Write the OpenAPI specs of huddle-node's two APIs from the code (aiohttp-pydantic reads the typed views):

    python tools/openapi.py            # writes docs/openapi/node-api.json and panel.json
    python tools/openapi.py --check    # fails if they are out of date (the tests run this)

The node API (mutual TLS, port 8450 + ID) is beacon/control/node_api.py; the panel (port 8500) is
beacon/control/panel.py. A running panel also serves its spec at /oas/spec.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from aiohttp_pydantic.oas.view import generate_oas

from beacon.control.node_api import build_node_api
from beacon.control.panel import SPEC_VERSION, build_panel

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "openapi"


class _Nothing:
    """Stands in for huddle-node: building the apps only registers their routes."""

    main_id = 1
    pin_hash = ""


def specs() -> dict[str, dict[str, Any]]:
    node = generate_oas([build_node_api(_Nothing(), 1)], SPEC_VERSION, "Huddle node API (mutual TLS)")  # type: ignore[arg-type]
    panel = generate_oas([build_panel(_Nothing())], SPEC_VERSION, "Huddle panel API")  # type: ignore[arg-type]
    return {"node-api.json": node, "panel.json": panel}


def rendered() -> dict[str, str]:
    return {name: json.dumps(spec, indent=2, sort_keys=True) + "\n" for name, spec in specs().items()}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="fail if the committed specs are out of date")
    args = parser.parse_args()
    stale = []
    for name, text in rendered().items():
        path = OUT / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                stale.append(name)
        else:
            OUT.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path.relative_to(ROOT)}")
    if stale:
        sys.exit(f"out of date: {', '.join(stale)} (run python tools/openapi.py)")


if __name__ == "__main__":
    main()
