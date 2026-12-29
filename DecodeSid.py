#!/usr/bin/env python3
"""Convert a raw hex SID string to its canonical (S-1-5-...) form."""

import argparse
import sys

from impacket.dcerpc.v5.dtypes import SID


def hex_to_canonical(raw_hex: str) -> str:
    # Tolerate 0x prefixes, whitespace, and separators like ':' or '-'
    cleaned = raw_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    for sep in (" ", ":", "-", "\\x"):
        cleaned = cleaned.replace(sep, "")

    sid_bytes = bytes.fromhex(cleaned)
    sid = SID(sid_bytes)
    return sid.formatCanonical()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert a raw hex SID string to canonical SID form."
    )
    parser.add_argument(
        "-hex",
        "--hex",
        dest="hex",
        required=True,
        metavar="RAW_SID",
        help="Raw SID as a hex string (e.g. 0105000000000005...)",
    )
    args = parser.parse_args()

    try:
        print(hex_to_canonical(args.hex))
    except ValueError as exc:
        print(f"[!] Invalid hex input: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"[!] Failed to parse SID: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
