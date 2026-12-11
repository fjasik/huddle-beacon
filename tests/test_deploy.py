import importlib.util
from pathlib import Path

from beacon.__main__ import keygen
from beacon.trust.certs import read_key

TOOLS = Path(__file__).resolve().parent.parent / "tools"


def load_tool(name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_keygen_makes_the_key_once(tmp_path: Path) -> None:
    path = tmp_path / "etc" / "beacon.key"
    pub = keygen(path)
    assert keygen(path) == pub == read_key(path).pub.hex()
