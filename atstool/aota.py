"""AOTA over-the-air images (Actions Zephyr SDK, e.g. JBL Flip 7 app downloads): decode only.

Container (SDK build_ota_image.py): "AOTA", u32 header CRC-32 (bytes 8..0x3FF), u16 version, u16 header size,
u16 file count, u16 flags, u16 directory offset (0x200), u16 data offset (0x400), u32 data end, u32 data CRC-32
(data offset..end); 32-byte directory entries: name[12], 4 pad, u32 offset, u32 length, 4 pad, u32 CRC-32.

Seen in the wild, the outer file is stored as 34-byte lines (32 data bytes + 2 check bytes), and TEMP.bin is
flash-cipher encrypted (key = its most common 32-byte block, the encrypted zero block). Decrypted, TEMP.bin is a
"sys" ACTHHTCA installer followed by "LZMA" chunks (u32 header size 0x10, u32 packed size, u32 unpacked size,
then an xz stream) that inflate to an inner, plaintext AOTA holding zephyr.bin and sdfs.bin.
"""

import collections
import json
import lzma
import struct
import zlib
from pathlib import Path

from .crypto import require
from .flashimage import BLOCK, KEY_SLICE, RECORD, Codec, parse_sdfs, sha256

MAGIC = b"AOTA"
MANIFEST = "aota.json"
SOURCE = "source.bin"
CHUNK = b"LZMA\x10\x00\x00\x00"
XZ_MAGIC = b"\xfd7zXZ\x00"
SDFS_HEAD = b"sdfs.bin\0\0\0\0"


def is_aota(data):
    return data.startswith(MAGIC)


def parse(data):
    """(members, checks) of a plain (line-check-free) AOTA image, or raise."""
    require(len(data) >= 0x400 and data.startswith(MAGIC), "not an AOTA image")
    header_crc, version, _header_size, count, _flags, dir_offset, data_offset, end, data_crc = \
        struct.unpack_from("<IHHHHHHII", data, 4)
    require(0 < count <= 32 and dir_offset + 32 * count <= data_offset <= end <= len(data), "bad AOTA header")
    require(zlib.crc32(data[8:data_offset]) == header_crc, "AOTA header CRC mismatch")
    members = []
    for i in range(count):
        name, offset, length, crc = struct.unpack_from("<12s4xII4xI", data, dir_offset + 32 * i)
        name = name.split(b"\0")[0].decode("ascii")
        require(name and "/" not in name and offset + length <= len(data), f"bad AOTA entry {i}")
        members.append(dict(name=name, offset=offset, bytes=length,
                            crc32_ok=zlib.crc32(data[offset:offset + length]) == crc))
    checks = dict(version=f"{version:#x}", data_crc_ok=zlib.crc32(data[data_offset:end]) == data_crc)
    return members, checks


def strip_lines(data):
    """Drop the 2 check bytes from every 34-byte line."""
    return b"".join(data[o:o + BLOCK] for o in range(0, len(data), RECORD))


def unwrap(raw):
    """(plain AOTA bytes, stored-as-34-byte-lines?)."""
    try:
        parse(raw)
        return raw, False
    except ValueError:
        require(len(raw) % RECORD == 0, "not an AOTA image (neither plain nor 34-byte lines)")
        plain = strip_lines(raw)
        parse(plain)
        return plain, True


def decrypt_temp(data):
    """Decrypt a flash-cipher TEMP.bin; None if it does not decrypt to an ACTHHTCA image."""
    if len(data) < BLOCK or len(data) % BLOCK:
        return None
    key = collections.Counter(data[o:o + BLOCK] for o in range(0, len(data), BLOCK)).most_common(1)[0][0]
    codec = Codec(bytes(KEY_SLICE.start) + key)
    if not codec.decrypt(data[:BLOCK]).startswith(b"ACTHHTCA"):
        return None
    return b"".join(codec.decrypt(data[o:o + BLOCK]) for o in range(0, len(data), BLOCK))


def split_chunks(plain):
    """(installer bytes, inflated payload, chunk count) of a decrypted TEMP.bin."""
    start = 0
    while True:
        start = plain.find(CHUNK, start)
        require(start >= 0, "no LZMA chunks in TEMP.bin")
        if plain[start + 16:start + 22] == XZ_MAGIC:
            break
        start += 1
    out, pos, count = [], start, 0
    while plain[pos:pos + 8] == CHUNK:
        packed, unpacked = struct.unpack_from("<II", plain, pos + 8)
        data = lzma.decompress(plain[pos + 16:pos + 16 + packed])
        require(len(data) == unpacked, f"LZMA chunk {count} inflates to {len(data)} bytes, expected {unpacked}")
        out.append(data)
        pos += 16 + packed
        count += 1
    require(not any(plain[pos:]), "unexpected data after the last LZMA chunk")
    return plain[:start], b"".join(out), count


def _sdfs_files(data, out):
    entries, _ = parse_sdfs(data)
    out.mkdir()
    for name, e in entries.items():
        (out / name).write_bytes(data[e["offset"]:e["offset"] + e["size"]])
    return len(entries)


def decode(raw, out: Path, _nested=False):
    plain, lines = unwrap(raw)
    members, checks = parse(plain)
    out.mkdir(parents=True, exist_ok=False)
    if not _nested:
        (out / SOURCE).write_bytes(raw)
    for m in members:
        data = plain[m["offset"]:m["offset"] + m["bytes"]]
        m["sha256"] = sha256(data)
        (out / m["name"]).write_bytes(data)
        temp = decrypt_temp(data) if m["name"].upper() == "TEMP.BIN" else None
        if temp is not None:
            installer, inner, count = split_chunks(temp)
            sub = out / (m["name"] + ".d")
            sub.mkdir()
            (sub / "decrypted.bin").write_bytes(temp)
            (sub / "installer.bin").write_bytes(installer)
            m["flash_cipher"] = dict(decrypted="decrypted.bin", installer="installer.bin", lzma_chunks=count,
                                     inner_bytes=len(inner))
            if is_aota(inner):
                m["flash_cipher"]["inner_aota"] = decode(inner, sub / "inner", _nested=True)
            else:
                (sub / "payload.bin").write_bytes(inner)
        elif data.startswith(SDFS_HEAD):
            m["sdfs_files"] = _sdfs_files(data, out / (m["name"] + ".d"))
    manifest = dict(format="actions-aota", stored_as_34_byte_lines=lines, checks=checks, members=members)
    if not _nested:
        manifest.update(source=SOURCE, source_sha256=sha256(raw))
        (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest
