"""Inspect VM_BT_PLIST records in an ATS283x flash dump or standalone NVRAM block."""

import argparse
import json
import re
import zlib
from pathlib import Path

from .factory import FACTORY_BLOCK, RECORD, TRAILER

PAIRING_NAME = re.compile(rb"VM_BT_PLIST[0-9]+")
VALUE_SIZE = 56
KEY_OFFSET, KEY_SIZE = 0x24, 16
PEER_NAME_OFFSET = 0x06


def peer_name(value):
    """Decode the inferred NUL-padded peer-name field, not arbitrary printable runs."""
    raw, terminator, padding = value[PEER_NAME_OFFSET:KEY_OFFSET].partition(b"\0")
    if not raw or not terminator or any(padding):
        return None
    try:
        name = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return name if name.isprintable() else None


def snapshot_records(area, start, data_end, flash_base):
    rows = []
    seen = set()
    device_mac = None
    at = start
    while at < data_end:
        if at + RECORD.size > data_end:
            raise ValueError(f"truncated NVRG record header at NVRAM offset {at:#x}")
        name_hash, total, metadata, name_size, value_size = RECORD.unpack_from(area, at)
        used = RECORD.size + name_size + value_size
        name_at = at + RECORD.size
        value_at = name_at + name_size
        if not name_size or total != (used + 3) & ~3 or at + total > data_end:
            raise ValueError(f"invalid NVRG record length at NVRAM offset {at:#x}")
        name = area[name_at:value_at]
        if not name.endswith(b"\0") or b"\0" in name[:-1]:
            raise ValueError(f"invalid NVRG record name at NVRAM offset {at:#x}")
        if name == b"BT_MAC\0":
            value = area[value_at:value_at + value_size]
            if name in seen or not re.fullmatch(rb"[0-9A-Fa-f]{12}", value):
                raise ValueError(f"invalid or duplicate BT_MAC at NVRAM offset {at:#x}")
            seen.add(name)
            device_mac = bytes.fromhex(value.decode("ascii")).hex(":").upper()
        elif PAIRING_NAME.fullmatch(name[:-1]):
            if name in seen or value_size != VALUE_SIZE:
                raise ValueError(f"unexpected VM_BT_PLIST layout at NVRAM offset {at:#x}")
            seen.add(name)
            value = area[value_at:value_at + value_size]

            def offset(position):
                result = {"nvram": f"{position:#x}"}
                if flash_base is not None:
                    result["flash"] = f"{flash_base + position:#x}"
                return result

            key_start = offset(value_at + KEY_OFFSET)
            address = value[:PEER_NAME_OFFSET]

            rows.append({
                "name": name[:-1].decode("ascii"),
                "record_offset": offset(at),
                "name_hash": f"{name_hash:#010x}",
                "header_metadata_unidentified": f"{metadata:#06x}",
                "record_bytes": total,
                "name_bytes_including_nul": name_size,
                "value_bytes": value_size,
                "value_offset": offset(value_at),
                "populated": any(value),
                "peer_mac": address[::-1].hex(":").upper() if any(address) else None,
                "peer_name": peer_name(value),
                "link_key_field": {
                    "value_offset": f"{KEY_OFFSET:#x}",
                    "offset": key_start,
                    "bytes": KEY_SIZE,
                    "nonzero": any(value[KEY_OFFSET:KEY_OFFSET + KEY_SIZE]),
                    "contents": "redacted",
                },
                "unidentified_value_ranges": ["0x34–0x37"],
            })
        at += total
    return device_mac, sorted(rows, key=lambda row: int(row["name"].removeprefix("VM_BT_PLIST")))


def inspect(raw, *, history=False):
    size = len(raw)
    if size == FACTORY_BLOCK:
        base = None
        area = raw
    elif size >= 0x80000 and not (size & (size - 1)):
        base = size - FACTORY_BLOCK
        area = raw[base:]
    else:
        raise ValueError("expected a 64 KiB NVRAM block or an ATS283x raw flash-chip-sized dump")

    segments = {}
    bad_crc = []
    for match in re.finditer(rb"NVRG", area):
        trailer = match.start()
        end = trailer + TRAILER.size
        if end > len(area):
            continue
        _, sequence, start, segment_size, data_size, crc = TRAILER.unpack_from(area, trailer)
        if start + segment_size != end or not (0 <= data_size <= segment_size - TRAILER.size):
            continue
        if zlib.crc32(area[start:end - 4]) != crc:
            bad_crc.append(f"{trailer:#x}")
            continue
        if sequence in segments:
            raise ValueError(f"duplicate CRC-valid NVRG sequence {sequence:#x}")
        segments[sequence] = (start, start + data_size)
    if not segments:
        raise ValueError("no CRC-valid NVRG snapshots found in the NVRAM block")

    mask = 0xFFFFFFFF
    newest = next((seq for seq in segments
                   if all(((seq - other) & mask) < 0x80000000 for other in segments)), None)
    if newest is None:
        raise ValueError("ambiguous NVRG sequence order")
    ordered = sorted(segments, key=lambda seq: (newest - seq) & mask)
    snapshots = []
    for seq in ordered if history else [newest]:
        start, data_end = segments[seq]
        device_mac, items = snapshot_records(area, start, data_end, base)
        snapshots.append({"sequence": f"{seq:#x}", "nvram_offset": f"{start:#x}",
                          "device_mac": device_mac, "items": items})
    if not any(snapshot["items"] for snapshot in snapshots):
        raise ValueError("no VM_BT_PLIST records in the selected CRC-valid snapshots")
    return {
        "input_type": "nvram" if base is None else "raw_flash",
        "crc_valid_snapshots": len(segments),
        "crc_invalid_trailer_offsets": bad_crc,
        "field_note": "The key field was confirmed for PLIST1; the same offset is inferred for other slots.",
        "peer_mac_note": ("Reversed six-byte field at value offsets 0x00–0x05, "
                          "confirmed for PLIST1; null means all six bytes are zero."),
        "peer_name_note": ("Inferred NUL-padded UTF-8 field at value offsets 0x06–0x23. "
                           "Names are stored for paired devices, not a live connection list; "
                           "null means empty or not decodable in this format."),
        "snapshots_newest_first": snapshots,
    }


def add_arguments(parser):
    parser.add_argument("input", type=Path, help="raw flash dump or 64 KiB NVRAM block")
    parser.add_argument("--history", action="store_true", help="include older CRC-valid snapshots")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    add_arguments(parser)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(inspect(args.input.read_bytes(), history=args.history), indent=2))
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")


if __name__ == "__main__":
    main()
