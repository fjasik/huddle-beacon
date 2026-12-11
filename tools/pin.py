"""The panel's PIN: made once, kept on this PC; the nodes only ever get its hash.

python tools/pin.py          # make it if missing; print where it is
python tools/pin.py --new    # replace it (then redeploy the nodes' configs)
"""

from __future__ import annotations

import argparse
import secrets
from pathlib import Path

from beacon.config import hash_pin

DATA = Path(__file__).resolve().parent.parent / "data"
PIN_FILE = DATA / "control-pin.txt"
HASH_FILE = DATA / "control-pin.hash"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--new", action="store_true", help="replace the PIN")
    args = parser.parse_args()
    if args.new or not PIN_FILE.exists():
        PIN_FILE.parent.mkdir(parents=True, exist_ok=True)
        PIN_FILE.write_text(f"{secrets.randbelow(10**6):06d}\n", encoding="utf-8")
        print(f"new PIN: {PIN_FILE.read_text(encoding='utf-8').strip()}")
    # A stored hash keeps the rendered configs identical between deploys; a fresh salt would change them every time.
    if args.new or not HASH_FILE.exists():
        HASH_FILE.write_text(hash_pin(PIN_FILE.read_text(encoding="utf-8").strip()) + "\n", encoding="utf-8")
    print(f"PIN in {PIN_FILE}, its hash in {HASH_FILE}")


if __name__ == "__main__":
    main()
