from pathlib import Path

import pytest

from ot_asset_inventory.inventory import Inventory
from ot_asset_inventory.packets import decode, read_frames

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def analyze(*names: str) -> Inventory:
    inv = Inventory()
    for name in names:
        with open(SAMPLES / name, "rb") as fh:
            inv.feed(decode(f) for f in read_frames(fh))
    return inv.finalize()


@pytest.fixture(scope="session")
def plant() -> Inventory:
    return analyze("riverside_plant.pcap")
