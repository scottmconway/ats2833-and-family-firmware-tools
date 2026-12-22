"""Plaintext factory properties (BT_NAME, BT_LE_NAME, volumes, ...) in a flash image.

The factory block is one NVRG segment (the same format as the NVRAM block after it):
- records from the start: <u32 name-hash><u16 total length, 4-aligned><u16 0><u16 name length><u16 value length>,
  then the name and the value (both NUL-terminated), zero-padded;
- zero fill up to a 24-byte trailer at the segment end: "NVRG", seq, offset, segment size, data length, CRC-32.
The CRC is zlib CRC-32 over the whole segment up to the CRC field. The name hash algorithm is unknown, so
values can be changed but new names cannot be added.
"""
import struct
import zlib

FACTORY_BLOCK = 0x10000
TRAILER = struct.Struct("<4sIIIII")
RECORD = struct.Struct("<IHHHH")


def factory_base(image):
    """The factory block is the second-to-last 64 KiB block (0x1E0000 on a 2 MiB chip)."""
    return len(image) - 2 * FACTORY_BLOCK


def parse(image, base=None):
    base = factory_base(image) if base is None else base
    area = image[base:base + FACTORY_BLOCK]
    magic_at = area.find(b"NVRG")
    if magic_at < 0:
        raise ValueError("no NVRG trailer in the factory area")
    _, seq, offset, size, data_len, crc = TRAILER.unpack_from(area, magic_at)
    if magic_at + TRAILER.size != size or offset != 0:
        raise ValueError("unexpected NVRG trailer position")
    if zlib.crc32(area[:size - 4]) != crc:
        raise ValueError("factory segment CRC mismatch")
    if any(area[data_len:magic_at]) or set(area[size:]) - {0xFF}:
        raise ValueError("unexpected bytes outside the records")
    records, at = [], 0
    while at < data_len:
        name_hash, total, zero, name_len, value_len = RECORD.unpack_from(area, at)
        body = area[at + RECORD.size:at + total]
        name, value = body[:name_len], body[name_len:name_len + value_len]
        if zero or total != _record_size(name_len, value_len) or not name.endswith(b"\0") or not value.endswith(b"\0") \
                or any(body[name_len + value_len:]):
            raise ValueError(f"malformed record at {at:#x}")
        records.append((name_hash, name[:-1].decode("ascii"), value[:-1]))
        at += total
    if at != data_len:
        raise ValueError("records overrun the data length")
    return dict(seq=seq, size=size, records=records)


def _record_size(name_len, value_len):
    return (RECORD.size + name_len + value_len + 3) & ~3


def build(image, records, seq, size, base=None):
    base = factory_base(image) if base is None else base
    data = b""
    for name_hash, name, value in records:
        n, v = name.encode("ascii") + b"\0", value + b"\0"
        record = RECORD.pack(name_hash, _record_size(len(n), len(v)), 0, len(n), len(v)) + n + v
        data += record + bytes(-len(record) % 4)
    if len(data) > size - TRAILER.size:
        raise ValueError(f"records need {len(data)} bytes; the segment holds {size - TRAILER.size}")
    segment = data + bytes(size - TRAILER.size - len(data))
    segment += TRAILER.pack(b"NVRG", seq, 0, size, len(data), 0)[:-4]
    segment += struct.pack("<I", zlib.crc32(segment))
    patched = bytearray(image)
    patched[base:base + size] = segment
    return bytes(patched)


def set_values(image, changes, base=None):
    """Return a new image with existing properties set to new values; refuses unknown names."""
    info = parse(image, base)
    names = [name for _, name, _ in info["records"]]
    for name, value in changes.items():
        if name not in names:
            raise ValueError(f"{name} is not an existing factory property")
        if not value or b"\0" in value or any(c < 0x20 or c > 0x7E for c in value):
            raise ValueError(f"{name}: value must be non-empty printable ASCII")
    records = [(h, n, changes.get(n, v)) for h, n, v in info["records"]]
    patched = build(image, records, info["seq"], info["size"], base)
    check = parse(patched, base)
    if check["records"] != records:
        raise AssertionError("rebuilt factory area does not parse back")
    return patched
