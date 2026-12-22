"""ACTTEST0 containers (Actions production-test / ATT bundles): decode to a directory and repack.

Layout (all little-endian):
  0x00 "ACTTEST0", u32 header CRC-32 (bytes 12..0x1FF), u32 member count, u32 version (0x01000000),
       u32 total file size, u32 data CRC-32 (bytes 0x200..end), u32 0
  0x20 32-byte entries: name[12], u32 word_a, u32 offset, u32 size, u32 word_b, u32 member CRC-32
       (word_a/word_b are 0 for plain files and an address such as 0x61000 for the p*.bin test programs)
  members follow the directory, each 512-byte aligned; zero padding always reaches the next boundary
  strictly after a member (or the directory), so an exact multiple of 512 gets a whole empty sector.
  Member padding is 0xFF in some builds and zero in others; the directory is zero padded.
Older (version 0) containers carry no usable container CRCs; they are decoded but not repacked.
Members that are Actions .fw packages are also decoded into "<name>.d" (see package.py).
"""

import json
import struct
import zlib
from pathlib import Path

from . import package
from .crypto import require
from .flashimage import sha256

MAGIC = b"ACTTEST0"
VERSION = 0x01000000
ENTRY = 32
ALIGN = 0x200
MANIFEST = "acttest.json"
SOURCE = "source.fw"


def is_acttest(data):
    return data.startswith(MAGIC)


def _align(n):
    """The next 512-byte boundary strictly after N (an exact multiple still gets one padding sector)."""
    return (n // ALIGN + 1) * ALIGN


def parse(data):
    require(is_acttest(data) and len(data) >= ALIGN, "not an ACTTEST0 container")
    header_crc, count, version, total, data_crc = struct.unpack_from("<5I", data, 8)
    require(0 < count and ENTRY + count * ENTRY <= len(data), f"implausible member count {count}")
    members = []
    for i in range(count):
        at = ENTRY + i * ENTRY
        name = data[at:at + 12].split(b"\0")[0].decode("ascii")
        word_a, offset, size, word_b, crc = struct.unpack_from("<5I", data, at + 12)
        require(name and "/" not in name and offset + size <= len(data), f"bad ACTTEST0 entry {i}")
        members.append(dict(name=name, offset=offset, size=size, word_a=word_a, word_b=word_b, crc32=crc,
                            crc_ok=zlib.crc32(data[offset:offset + size]) == crc))
    checks = dict(pad_byte=f"{pad_byte(data, members):#04x}", version=f"{version:#x}", total_size_ok=total == len(data),
                  header_crc_ok=zlib.crc32(data[12:ALIGN]) == header_crc,
                  data_crc_ok=zlib.crc32(data[ALIGN:]) == data_crc)
    return members, checks


def pad_byte(data, members):
    first = min(members, key=lambda m: m["offset"])
    end = first["offset"] + first["size"]
    return data[end] if end < len(data) else 0


def build(members, files, version=VERSION, pad=0):
    """A container with MEMBERS (dicts with name/offset/word_a/word_b, in directory order) holding FILES[name]; data is
    laid out in the original offset order. Reproduces the stock layout exactly when nothing changed."""
    directory = bytearray(_align(ENTRY + len(members) * ENTRY))
    cursor, placed = len(directory), {}
    for m in sorted(members, key=lambda m: m["offset"]):
        placed[m["name"]] = cursor
        cursor = _align(cursor + len(files[m["name"]]))
    body = bytearray([pad]) * cursor
    body[:len(directory)] = directory
    for i, m in enumerate(members):
        data = files[m["name"]]
        body[placed[m["name"]]:placed[m["name"]] + len(data)] = data
        at = ENTRY + i * ENTRY
        require(len(m["name"]) <= 12, f"member name {m['name']} is longer than 12 characters")
        body[at:at + 12] = m["name"].encode("ascii").ljust(12, b"\0")
        struct.pack_into("<5I", body, at + 12, m["word_a"], placed[m["name"]], len(data), m["word_b"],
                         zlib.crc32(data))
    body[:8] = MAGIC
    struct.pack_into("<IIIII", body, 12, len(members), version, len(body), zlib.crc32(body[ALIGN:]), 0)
    struct.pack_into("<I", body, 8, zlib.crc32(body[12:ALIGN]))
    return bytes(body)


def decode(raw, out: Path):
    members, checks = parse(raw)
    out.mkdir(parents=True, exist_ok=False)
    (out / SOURCE).write_bytes(raw)
    files_dir = out / "files"
    files_dir.mkdir()
    listing = []
    for m in members:
        data = raw[m["offset"]:m["offset"] + m["size"]]
        item = dict(m, sha256=sha256(data))
        if package.is_package(data):
            try:
                package.decode(data, files_dir / (m["name"] + package.NESTED_SUFFIX))
                item["nested_package"] = m["name"] + package.NESTED_SUFFIX
            except ValueError as error:
                item["nested_package_error"] = f"kept as a file: {error}"
        if "nested_package" not in item:
            (files_dir / m["name"]).write_bytes(data)
        listing.append(item)
    manifest = dict(format="actions-acttest0", source=SOURCE, source_sha256=sha256(raw), checks=checks,
                    members=listing)
    (out / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def repack(directory: Path):
    manifest = json.loads((directory / MANIFEST).read_text())
    raw = (directory / manifest["source"]).read_bytes()
    require(sha256(raw) == manifest["source_sha256"], f"{manifest['source']} does not match {MANIFEST}")
    members, checks = parse(raw)
    files, report = {}, dict(changed=[])
    for m, item in zip(members, manifest["members"]):
        if "nested_package" in item:
            data, sub = package.repack(directory / "files" / item["nested_package"])
            if any(v for k, v in sub.items() if k != "manifest_changes"):
                report.setdefault("nested", {})[m["name"]] = sub
        else:
            data = (directory / "files" / m["name"]).read_bytes()
        files[m["name"]] = data
        if sha256(data) != item["sha256"]:
            report["changed"].append(dict(name=m["name"], bytes=len(data)))
    if not report["changed"]:
        return raw, report
    require(checks["version"] == f"{VERSION:#x}" and checks["header_crc_ok"] and checks["data_crc_ok"],
            "only version 0x1000000 containers with valid CRCs can be rebuilt")
    data = build(members, files, pad=pad_byte(raw, members))
    rebuilt, _ = parse(data)
    require(all(r["crc_ok"] for r in rebuilt), "rebuilt container fails its member CRCs")
    return data, report
