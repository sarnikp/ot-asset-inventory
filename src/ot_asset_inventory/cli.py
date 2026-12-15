"""Command line interface: `ot-inventory analyze` and `ot-inventory live`."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .export import write_all
from .inventory import Inventory
from .packets import decode, read_frames
from .protocols import REGISTRY

FORMATS = ("json", "csv", "graphml", "html")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ot-inventory",
                                description="Passive OT/ICS asset inventory. Reads traffic, never sends any.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="build an inventory from one or more pcap/pcapng files ('-' = stdin)")
    a.add_argument("captures", nargs="+")
    _common(a)

    lv = sub.add_parser("live", help="passively sniff an interface (Linux, needs CAP_NET_RAW)")
    lv.add_argument("-i", "--interface", required=True)
    lv.add_argument("-d", "--duration", type=float, default=60.0, help="seconds to listen (default 60)")
    lv.add_argument("-c", "--count", type=int, help="stop after N frames")
    lv.add_argument("--no-promisc", action="store_true", help="do not enable promiscuous mode")
    _common(lv)

    sub.add_parser("protocols", help="list supported protocols")
    return p


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("-o", "--out", type=Path, default=Path("inventory-out"), help="output directory")
    p.add_argument("-f", "--format", action="append", choices=FORMATS,
                   help="output format (repeatable, default: all)")
    p.add_argument("--include-non-ot", action="store_true",
                   help="also map non-OT IPv4 conversations (IT traffic) as generic edges")
    p.add_argument("-q", "--quiet", action="store_true")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "protocols":
        for parser in REGISTRY:
            ports = ", ".join(f"{t}/{n}" for t, n in parser.ports) or "ethertype 0x8892"
            print(f"{parser.name:14} {ports:28} {parser.description}")
        return 0

    inv = Inventory(include_non_ot=args.include_non_ot)
    if args.cmd == "analyze":
        sources = []
        for cap in args.captures:
            if cap == "-":
                inv.feed(decode(f) for f in read_frames(sys.stdin.buffer))
                sources.append("stdin")
            else:
                with open(cap, "rb") as fh:
                    inv.feed(decode(f) for f in read_frames(fh))
                sources.append(Path(cap).name)
        source = ", ".join(sources)
    else:
        from .live import capture
        try:
            inv.feed(decode(f) for f in capture(args.interface, args.duration, args.count,
                                                not args.no_promisc))
        except PermissionError:
            print("error: live capture needs root or CAP_NET_RAW", file=sys.stderr)
            return 2
        except KeyboardInterrupt:
            pass
        source = f"live:{args.interface}"

    inv.finalize()
    written = write_all(inv, args.out, source, tuple(args.format or FORMATS))
    if not args.quiet:
        print_table(inv)
        for kind, path in written.items():
            print(f"  wrote {kind:16} {path}")
    return 0


def print_table(inv: Inventory) -> None:
    s = inv.summary()
    print(f"{s['packets']} frames, {s['ot_packets']} OT packets, {s['assets']} assets, "
          f"{s['connections']} connections\n")
    rows = [("ASSET", "ROLE", "VENDOR", "MODEL / NAME", "FIRMWARE", "PROTOCOLS")]
    for a in sorted(inv.assets.values(), key=lambda a: a.key):
        rows.append((a.key, a.role, a.identity.get("vendor") or a.mac_vendor or "",
                     a.identity.get("model") or a.identity.get("name") or a.identity.get("product_name") or "",
                     a.identity.get("firmware") or "",
                     ",".join(sorted(a.served | a.consumed))))
    widths = [min(max(len(r[i]) for r in rows), 32) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c[:w].ljust(w) for c, w in zip(r, widths)).rstrip())
    print()
