"""Malformed traffic must never crash an inventory run, and the tool must stay passive."""
import random
import re
from pathlib import Path

from ot_asset_inventory.inventory import Inventory
from ot_asset_inventory.packets import Frame, decode, read_frames
from conftest import SAMPLES

PKG = Path(__file__).resolve().parent.parent / "src" / "ot_asset_inventory"


def test_fuzzed_frames_do_not_crash():
    rng = random.Random(1234)
    with open(SAMPLES / "riverside_plant.pcap", "rb") as fh:
        frames = list(read_frames(fh))
    inv = Inventory()
    for _ in range(40):
        for f in frames:
            data = bytearray(f.data)
            mode = rng.randrange(3)
            if mode == 0 and len(data) > 14:
                data = data[:rng.randrange(14, len(data))]
            elif mode == 1:
                for _ in range(rng.randrange(1, 6)):
                    data[rng.randrange(len(data))] = rng.randrange(256)
            else:
                start = min(len(data), 54)
                data[start:] = bytes(rng.randrange(256) for _ in range(len(data) - start))
            inv.feed([decode(Frame(f.ts, f.linktype, bytes(data)))])
    inv.finalize()


def test_package_never_transmits():
    """Passive guarantee: no send/sendto/connect calls anywhere in the package."""
    pattern = re.compile(r"\.(send|sendto|sendall|sendmsg|connect)\(")
    offenders = [p.name for p in PKG.rglob("*.py") if pattern.search(p.read_text())]
    assert offenders == []


def test_samples_are_reproducible(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen", PKG.parent.parent / "tools" / "gen_samples.py")
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    gen.main(str(tmp_path))
    for p in SAMPLES.glob("*.pcap*"):
        assert (tmp_path / p.name).read_bytes() == p.read_bytes(), p.name
