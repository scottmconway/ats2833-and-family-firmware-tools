"""Actions .fw update packages: decode to a directory and repack a (possibly edited) directory.

Layout:
  16-byte header: "100TMFWFSTCA" + u32 FAT image size
  FAT32 image (OEM name "ACTS-FWT001"); each file is XOR 0x38 encoded or wrapped as an encrypted module
  optional trailer: FWU v3 wrapper around a SQLite manifest (tables such as ADFUS, FW_TYPE, FileTable)
A package may itself be XOR 0x38 encoded as a whole, and may contain nested packages.

Inside some packages a third layer applies under the XOR: the flash cipher (see flashimage.py). mbrec.bin is
then raw 32-byte cipher blocks (its 0x40-0x5F block is the key) and zephyr.bin/sdfs.bin are 34-byte records
(or, in some packages, raw blocks too);
these decode to plaintext ("xor38+flash-blocks" / "xor38+flash-records") and repack re-encrypts only changed
blocks, with record check bytes from the affine map learned from that file's own records.

Repacking edits the original FAT image in place: unchanged files keep their exact bytes and clusters, a changed
file is rewritten in its own clusters when it fits or moved to new contiguous clusters at the end, and changed
modules/FWU blobs are re-encrypted with their original keys. Manifest FileLength values are synced to the files.
"""

import copy
import hashlib
import json
import re
import sqlite3
import struct
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .crypto import (FWU_SIGNATURE, MAGIC, MODULE_SIGNATURE, decode_fwu, decode_module, encode_fwu,
                     encode_module, require, xor38)
from .flashimage import BLOCK, KEY_SLICE, RECORD, Codec

ACTIONS_MAGIC = b"100TMFWFSTCA"
FAT_OEM = b"ACTS-FWT001\0"
EOC = 0x0FFFFFFF
PACKAGE_MANIFEST = "package.json"
SOURCE = "source.fw"
NESTED_SUFFIX = ".d"
FLASH_HEADS = (b"ACTHHTCA", b"sdfs.bin\0\0\0\0")
FLASH_LAYERS = {"flash-blocks": BLOCK, "flash-records": RECORD}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def is_package(data):
    return data.startswith(ACTIONS_MAGIC) or xor38(data[:12]) == ACTIONS_MAGIC


@dataclass
class Entry:
    path: str
    stored_name: str
    directory: bool
    cluster: int
    size: int
    short_offset: int  # image offset of the 8.3 entry
    lfn_offsets: list
    parent_cluster: int


class FatImage:
    """The FAT32 volume of a package, editable in place. The stored image may stop before the volume's end."""

    def __init__(self, image):
        self.img = bytearray(image)
        require(self.img[:12] == FAT_OEM, "unsupported Actions FAT header")
        self.bps, spc, reserved, self.copies = struct.unpack_from("<HBHB", self.img, 11)
        sectors_per_fat = struct.unpack_from("<I", self.img, 36)[0]
        total_sectors = struct.unpack_from("<I", self.img, 32)[0]
        self.root = struct.unpack_from("<I", self.img, 44)[0]
        require(self.bps in (512, 1024, 2048, 4096) and spc in (1, 2, 4, 8, 16, 32, 64, 128)
                and reserved > 0 and self.copies in (1, 2) and sectors_per_fat > 0
                and struct.unpack_from("<H", self.img, 40)[0] == 0, "invalid FAT32 geometry")
        self.cluster_size = self.bps * spc
        self.fat_offset = reserved * self.bps
        self.fat_size = sectors_per_fat * self.bps
        self.data_offset = self.fat_offset + self.copies * self.fat_size
        require(self.data_offset < len(self.img), "FAT tables extend outside the stored image")
        first = self.img[self.fat_offset:self.fat_offset + self.fat_size]
        for i in range(1, self.copies):
            start = self.fat_offset + i * self.fat_size
            require(self.img[start:start + self.fat_size] == first, "FAT copies disagree")
        self.max_cluster = min(self.fat_size // 4,
                               2 + (total_sectors * self.bps - self.data_offset) // self.cluster_size) - 1

    def get(self, cluster):
        return struct.unpack_from("<I", self.img, self.fat_offset + 4 * cluster)[0] & 0x0FFFFFFF

    def set(self, cluster, value):
        for i in range(self.copies):
            struct.pack_into("<I", self.img, self.fat_offset + i * self.fat_size + 4 * cluster, value)

    def offset(self, cluster):
        return self.data_offset + (cluster - 2) * self.cluster_size

    def chain(self, cluster):
        result, seen = [], set()
        while 2 <= cluster < 0x0FFFFFF8:
            require(cluster <= self.max_cluster and cluster not in seen, f"bad FAT chain at {cluster:#x}")
            seen.add(cluster)
            result.append(cluster)
            cluster = self.get(cluster)
        return result

    def _ensure(self, length):
        if len(self.img) < length:
            self.img.extend(bytes(length - len(self.img)))

    def read(self, cluster, size):
        if cluster == 0:
            require(not size, "file with data but no clusters")
            return b""
        clusters = self.chain(cluster)
        require(size <= len(clusters) * self.cluster_size, "file size exceeds its cluster chain")
        self._ensure(self.offset(clusters[-1]) + self.cluster_size)
        data = b"".join(self.img[self.offset(c):self.offset(c) + self.cluster_size] for c in clusters)
        return data[:size]

    def walk(self, cluster=None, prefix="", out=None):
        out = [] if out is None else out
        cluster = self.root if cluster is None else cluster
        chain = self.chain(cluster)
        data = self.read(cluster, len(chain) * self.cluster_size)
        lfn, names = [], set()
        for position in range(0, len(data), 32):
            entry = data[position:position + 32]
            where = self.offset(chain[position // self.cluster_size]) + position % self.cluster_size
            if entry[0] == 0:
                break
            if entry[0] == 0xE5:
                lfn = []
                continue
            if entry[11] == 0x0F:
                lfn.append((where, entry))
                continue
            if entry[11] & 8:
                lfn = []
                continue
            stored = _entry_name(entry, [e for _, e in lfn])
            offsets = [w for w, _ in lfn]
            lfn = []
            if stored in (".", ".."):
                continue
            name = re.sub(r"~\d+$", "", stored)
            require(name and "/" not in name and "\\" not in name and name not in (".", ".."),
                    f"unsafe filename {stored!r}")
            require(name.casefold() not in names, f"duplicate filename {name}")
            names.add(name.casefold())
            start = struct.unpack_from("<H", entry, 20)[0] << 16 | struct.unpack_from("<H", entry, 26)[0]
            size = struct.unpack_from("<I", entry, 28)[0]
            item = Entry(prefix + name, stored, bool(entry[11] & 0x10), start, size, where, offsets, cluster)
            out.append(item)
            if item.directory:
                self.walk(start, item.path + "/", out)
        return out

    def used_clusters(self):
        return [c for c in range(2, self.max_cluster + 1) if self.get(c)]

    def allocate(self, count):
        """COUNT contiguous clusters after the highest one in use."""
        used = self.used_clusters()
        start = (max(used) + 1) if used else 2
        require(start + count - 1 <= self.max_cluster, "FAT volume is full")
        for i in range(count):
            self.set(start + i, start + i + 1 if i + 1 < count else EOC)
        return list(range(start, start + count))

    def free(self, cluster):
        for c in self.chain(cluster) if cluster else []:
            self.set(c, 0)

    def write_clusters(self, clusters, data):
        for i, c in enumerate(clusters):
            part = data[i * self.cluster_size:(i + 1) * self.cluster_size]
            self._ensure(self.offset(c) + self.cluster_size)
            self.img[self.offset(c):self.offset(c) + self.cluster_size] = part.ljust(self.cluster_size, b"\0")

    def store(self, entry, data):
        """Point ENTRY at DATA: reuse its clusters when it fits, else move it to new contiguous clusters."""
        need = -(-len(data) // self.cluster_size)
        old = self.chain(entry.cluster) if entry.cluster else []
        if need <= len(old):
            clusters = old[:need]
            for c in old[need:]:
                self.set(c, 0)
            if clusters:
                self.set(clusters[-1], EOC)
        else:
            self.free(entry.cluster)
            clusters = self.allocate(need)
        self.write_clusters(clusters, data)
        entry.cluster, entry.size = (clusters[0] if clusters else 0), len(data)
        struct.pack_into("<H", self.img, entry.short_offset + 20, entry.cluster >> 16)
        struct.pack_into("<H", self.img, entry.short_offset + 26, entry.cluster & 0xFFFF)
        struct.pack_into("<I", self.img, entry.short_offset + 28, len(data))

    def delete(self, entry):
        require(not entry.directory, "deleting directories is not supported")
        self.free(entry.cluster)
        for where in entry.lfn_offsets + [entry.short_offset]:
            self.img[where] = 0xE5

    def add(self, name, data, template):
        """New root-directory file NAME, stored like the vendor's (long name NAME~0, attribute 0)."""
        require(re.fullmatch(r"[A-Za-z0-9_.\-]{1,200}", name) is not None, f"unsupported new file name {name!r}")
        long_name = name + "~0"
        short = _short_name(name, {bytes(self.img[e.short_offset:e.short_offset + 11]) for e in self.walk()})
        units = long_name.encode("utf-16le") + b"\0\0"
        units += b"\xff" * (-len(units) % 26)
        pieces = [units[i:i + 26] for i in range(0, len(units), 26)]
        checksum = _name_checksum(short)
        entries = []
        for number in range(len(pieces), 0, -1):
            p = pieces[number - 1]
            entries.append(bytes([number | (0x40 if number == len(pieces) else 0)]) + p[:10] + b"\x0f\0"
                           + bytes([checksum]) + p[10:22] + b"\0\0" + p[22:26])
        base = bytearray(self.img[template.short_offset:template.short_offset + 32]) if template else bytearray(32)
        base[:11] = short
        base[11] = 0
        entries.append(bytes(base))
        slots = self._directory_slots(self.root, len(entries))
        for where, raw in zip(slots, entries):
            self.img[where:where + 32] = raw
        entry = Entry(name, long_name, False, 0, 0, slots[-1], slots[:-1], self.root)
        self.store(entry, data)
        return entry

    def _directory_slots(self, cluster, count):
        """COUNT consecutive free 32-byte slots at the end of a directory, growing it by one cluster if needed."""
        chain = self.chain(cluster)
        data = self.read(cluster, len(chain) * self.cluster_size)
        end = next((p for p in range(0, len(data), 32) if data[p] == 0), len(data))
        while end + 32 * count > len(chain) * self.cluster_size:
            new = self.allocate(1)[0]
            self.set(chain[-1], new)
            self.write_clusters([new], b"")
            chain.append(new)
        return [self.offset(chain[p // self.cluster_size]) + p % self.cluster_size
                for p in range(end, end + 32 * count, 32)]

    def stored_length(self, entries):
        """Stored images end at the last byte of data in the highest used cluster, like the vendor's."""
        used = self.used_clusters()
        if not used:
            return self.data_offset
        top = max(used)
        for e in entries:
            if e.cluster and not e.directory:
                chain = self.chain(e.cluster)
                if chain[-1] == top:
                    return self.offset(top) + e.size - (len(chain) - 1) * self.cluster_size
        return self.offset(top) + self.cluster_size


def _entry_name(entry, long_entries):
    if not long_entries:
        base = entry[:8].decode("ascii").rstrip(" ")
        ext = entry[8:11].decode("ascii").rstrip(" ")
        return base + ("." + ext if ext else "")
    count = long_entries[0][0] & 31
    require(long_entries[0][0] == count | 64 and count == len(long_entries), "invalid long-filename sequence")
    checksum = _name_checksum(entry[:11])
    for index, item in enumerate(long_entries):
        require(item[0] == (count - index | (64 if index == 0 else 0)) and item[13] == checksum,
                "invalid long-filename checksum or sequence")
    raw = b"".join(item[1:11] + item[14:26] + item[28:32] for item in reversed(long_entries))
    return raw.decode("utf-16le").split("\0", 1)[0]


def _name_checksum(short):
    value = 0
    for byte in short:
        value = (((value & 1) << 7) + (value >> 1) + byte) & 255
    return value


def _short_name(name, taken):
    stem, _, ext = name.rpartition(".") if "." in name else (name, "", "")
    clean = lambda s: re.sub(r"[^A-Z0-9_]", "", s.upper())
    stem, ext = clean(stem)[:8] or "FILE", clean(ext)[:3]
    for n in range(1, 1000):
        base = stem if n == 1 else stem[:7 - len(str(n))] + "~" + str(n)
        short = base.ljust(8).encode() + ext.ljust(3).encode()
        if short not in taken:
            return short
    raise ValueError(f"no free short name for {name}")


# ---- whole package ----

@dataclass
class Package:
    raw: bytes          # as stored (possibly XOR 0x38 as a whole)
    outer_xor: bool
    fat: FatImage
    trailer: bytes      # FWU-wrapped manifest, or b""

    @classmethod
    def parse(cls, raw):
        outer = not raw.startswith(ACTIONS_MAGIC)
        data = xor38(raw) if outer else raw
        require(data.startswith(ACTIONS_MAGIC) and len(data) >= 16 + 512, "not an Actions .fw package")
        size = struct.unpack_from("<I", data, 12)[0]
        require(16 + size <= len(data), "FAT image size exceeds the file")
        trailer = data[16 + size:]
        require(not trailer or trailer.startswith(MAGIC), "unrecognised bytes after the FAT image")
        package = cls(raw, outer, FatImage(data[16:16 + size]), trailer)
        package.stored_size = size
        return package

    def manifest(self):
        return decode_fwu(self.trailer) if self.trailer else None

    def build(self, entries, trailer, original_length):
        length = max(self.fat.stored_length(entries), original_length)
        image = bytes(self.fat.img[:length])
        data = ACTIONS_MAGIC + struct.pack("<I", len(image)) + image + trailer
        return xor38(data) if self.outer_xor else data


def decode_member(raw):
    """(decoded bytes, encoding) of one FAT file."""
    if raw.startswith(MAGIC) and raw[24:42] == MODULE_SIGNATURE:
        return decode_module(raw), "module"
    if raw.startswith(MAGIC) and raw[24:42] == FWU_SIGNATURE:
        return decode_fwu(raw), "fwu"
    return xor38(raw), "xor38"


def flash_codec(fat, entries):
    """The flash-cipher codec of a package whose mbrec.bin is encrypted (block 0 decrypts to ACTHHTCA), else None."""
    for e in entries:
        if e.directory or PurePosixPath(e.path).name.casefold() != "mbrec.bin":
            continue
        content, encoding = decode_member(fat.read(e.cluster, e.size))
        if encoding == "xor38" and len(content) >= KEY_SLICE.stop and len(content) % BLOCK == 0:
            codec = Codec(content)
            if codec.decrypt(content[:BLOCK]).startswith(b"ACTHHTCA"):
                return codec
    return None



def _flash_layer(path, content, codec):
    if codec is None:
        return None
    if PurePosixPath(path).name.casefold() == "mbrec.bin" and len(content) % BLOCK == 0:
        return "flash-blocks"
    if not content or not codec.decrypt(content[:BLOCK]).startswith(FLASH_HEADS):
        return None
    if len(content) % RECORD == 0:
        return "flash-records"
    if len(content) % BLOCK == 0:
        return "flash-blocks"  # e.g. Creative Pebble X zephyr.bin: cipher blocks without check bytes
    return None


def _units(cipher, layer):
    step = FLASH_LAYERS[layer]
    return [cipher[o:o + step] for o in range(0, len(cipher), step)]


def _record_codec(codec, cipher):
    """A copy of CODEC with the check-byte map learned from the records of CIPHER (raises if underdetermined)."""
    learned = copy.copy(codec)
    learned.check = {}
    learned.learn_check([(u[:BLOCK], u[BLOCK:]) for u in _units(cipher, "flash-records")])
    return learned


def flash_decrypt(cipher, layer, codec):
    """(plaintext, notes) of one flash-cipher member."""
    plain = b"".join(codec.decrypt(u[:BLOCK]) for u in _units(cipher, layer))
    notes = {}
    if layer == "flash-records":
        try:
            learned = _record_codec(codec, cipher)
            bad = [i for i, u in enumerate(_units(cipher, layer)) if learned.check_bytes(u[:BLOCK]) != u[BLOCK:]]
            notes["check_bytes"] = f"{len(bad)} records fail" if bad else "all records consistent"
        except ValueError as error:
            notes["check_bytes"] = f"not learned ({error}); changed records cannot be re-encrypted"
    return plain, notes


def flash_encrypt(original_cipher, layer, plain, codec):
    """Cipher units for PLAIN: blocks whose plaintext is unchanged keep their original bytes verbatim."""
    require(len(plain) % BLOCK == 0, f"flash-cipher files must stay a multiple of {BLOCK} bytes")
    old = _units(original_cipher, layer)
    learned = None
    out = []
    for i in range(len(plain) // BLOCK):
        block = plain[i * BLOCK:(i + 1) * BLOCK]
        if i < len(old) and len(old[i]) == FLASH_LAYERS[layer] and codec.decrypt(old[i][:BLOCK]) == block:
            out.append(old[i])
        elif layer == "flash-blocks":
            out.append(codec.encrypt(block))
        else:
            learned = learned or _record_codec(codec, original_cipher)
            out.append(learned.record(block))
    return b"".join(out)


def read_member(fat, e, codec):
    """(decoded bytes, encoding, notes) of one FAT file, including the flash-cipher layer when present."""
    content, encoding = decode_member(fat.read(e.cluster, e.size))
    layer = _flash_layer(e.path, content, codec) if encoding == "xor38" else None
    if layer is None:
        return content, encoding, {}
    plain, notes = flash_decrypt(content, layer, codec)
    return plain, f"{encoding}+{layer}", notes


def encode_member(original_raw, encoding, data, codec=None):
    base, _, layer = encoding.partition("+")
    if layer:
        require(base == "xor38" and layer in FLASH_LAYERS and codec is not None,
                f"cannot re-encode {encoding} (no flash-cipher key in this package)")
        return xor38(flash_encrypt(xor38(original_raw), layer, data, codec))
    if encoding == "module":
        return encode_module(original_raw, data)
    if encoding == "fwu":
        return encode_fwu(original_raw, data)
    require(encoding == "xor38", f"unknown encoding {encoding}")
    return xor38(data)


def manifest_summary(database):
    connection = _open_sqlite(database)
    try:
        tables = [r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        summary = {}
        for table in ("FW_TYPE", "VER", "SDK_VER", "ADFUS", "INF_DEVICE_NAME_32"):
            if table in tables:
                summary[table] = [list(r) for r in connection.execute(f'SELECT * FROM "{table}"')]
        return dict(tables=len(tables), values=summary)
    finally:
        connection.close()


def adfus_helpers(raw, prefix=""):
    """ADFU-server helpers named by the ADFUS manifest table of this package and of any nested packages:
    dicts with path, address (ADFUS NumberB, the load/run address), number_c (raw NumberC) and data."""
    package = Package.parse(raw)
    entries = package.fat.walk()
    by_name = {PurePosixPath(e.path).name.casefold(): e for e in entries if not e.directory}
    rows, database = [], package.manifest()
    if database is not None:
        connection = _open_sqlite(database)
        try:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ADFUS'").fetchone():
                rows = [r[:3] for r in connection.execute('SELECT * FROM "ADFUS"')]
        finally:
            connection.close()
    found = []
    for name, number_b, number_c in rows:
        e = by_name.get(str(name).casefold())
        if e is None:
            found.append(dict(path=prefix + str(name), error="named by ADFUS but not in the package"))
            continue
        data = decode_member(package.fat.read(e.cluster, e.size))[0]
        found.append(dict(path=prefix + e.path, address=int(number_b) & 0xFFFFFFFF, number_c=number_c, data=data))
    for e in entries:
        if e.directory:
            continue
        content = decode_member(package.fat.read(e.cluster, e.size))[0]
        if content.startswith(ACTIONS_MAGIC):
            try:
                found += adfus_helpers(content, prefix + e.path + NESTED_SUFFIX + "/")
            except ValueError as error:
                found.append(dict(path=prefix + e.path, error=f"nested package not readable: {error}"))
    return found


def _open_sqlite(database):
    connection = sqlite3.connect(":memory:")
    connection.deserialize(database)
    require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
            "manifest SQLite fails integrity_check")
    return connection


def _external(blob, length):
    """FileTable rows without embedded data reference a FAT file (NULL, or a 0 / "0" placeholder)."""
    return blob is None or (blob in (0, b"0", "0") and length != 1)


def sync_manifest(database, resized, present=None):
    """Return (database, changes). RESIZED maps casefolded file names to (old size, new size); external
    FileTable rows of that name whose FileLength equals the old size get the new size."""
    connection = _open_sqlite(database)
    try:
        columns = [r[1] for r in connection.execute("PRAGMA table_info(FileTable)")]
        if not {"FileName", "FileLength", "File"} <= set(columns):
            return database, []
        changes = []
        for rowid, name, length, blob in connection.execute(
                "SELECT rowid, FileName, FileLength, File FROM FileTable").fetchall():
            if not _external(blob, length):
                continue
            if present is not None and str(name).casefold() not in present:
                changes.append(dict(file=name, warning="referenced by the manifest but not in the package"))
                continue
            old, new = resized.get(str(name).casefold(), (None, None))
            if old is not None and old == length:
                connection.execute("UPDATE FileTable SET FileLength=? WHERE rowid=?", (new, rowid))
                changes.append(dict(file=name, old=length, new=new))
        if not any("new" in c for c in changes):
            return database, changes
        connection.commit()
        return connection.serialize(), changes
    finally:
        connection.close()


def decode(raw, out: Path):
    package = Package.parse(raw)
    entries = package.fat.walk()
    codec = flash_codec(package.fat, entries)
    out.mkdir(parents=True, exist_ok=False)
    (out / SOURCE).write_bytes(raw)
    files_dir = out / "files"
    files_dir.mkdir()
    listing = []
    for e in entries:
        target = files_dir / PurePosixPath(e.path)
        if e.directory:
            target.mkdir()
            listing.append(dict(path=e.path, directory=True))
            continue
        content, encoding, notes = read_member(package.fat, e, codec)
        item = dict(path=e.path, encoding=encoding, bytes=len(content), sha256=sha256(content), **notes)
        nested = target.with_name(target.name + NESTED_SUFFIX)
        if content.startswith(ACTIONS_MAGIC):
            try:
                Package.parse(content).fat.walk()
            except ValueError as error:
                item["nested_package_error"] = f"kept as a file: {error}"
            else:
                decode(content, nested)
                item["nested_package"] = nested.name
        if "nested_package" not in item:
            target.write_bytes(content)
        listing.append(item)
    manifest = dict(format="actions-fw-package", source=SOURCE, source_sha256=sha256(raw),
                    outer_xor38=package.outer_xor, files=listing)
    database = package.manifest()
    if database is not None:
        (out / "manifest.sqlite").write_bytes(database)
        manifest["manifest"] = dict(file="manifest.sqlite", sha256=sha256(database), **manifest_summary(database))
    (out / PACKAGE_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def repack(directory: Path, report=None):
    """Rebuild the package bytes from a decoded directory; returns (bytes, report)."""
    report = dict(changed=[], added=[], deleted=[], manifest_changes=[]) if report is None else report
    manifest = json.loads((directory / PACKAGE_MANIFEST).read_text())
    raw = (directory / manifest["source"]).read_bytes()
    require(sha256(raw) == manifest["source_sha256"], f"{manifest['source']} does not match {PACKAGE_MANIFEST}")
    package = Package.parse(raw)
    fat = package.fat
    entries = fat.walk()
    codec = flash_codec(fat, entries)
    by_path = {e.path: e for e in entries}
    files_dir = directory / "files"
    known, nested_dirs, resized = set(), set(), {}
    for item in manifest["files"]:
        known.add(item["path"])
        if item.get("directory"):
            continue
        e = by_path[item["path"]]
        disk = files_dir / PurePosixPath(item["path"])
        if "nested_package" in item:
            nested = disk.with_name(item["nested_package"])
            nested_dirs.add(nested)
            sub = dict(changed=[], added=[], deleted=[], manifest_changes=[])
            content = repack(nested, sub)[0]
            if any(sub.values()):
                report.setdefault("nested", {})[item["path"]] = sub
        elif disk.is_file():
            content = disk.read_bytes()
        else:
            fat.delete(e)
            report["deleted"].append(item["path"])
            continue
        if sha256(content) == item["sha256"]:
            continue
        original = fat.read(e.cluster, e.size)
        fat.store(e, encode_member(original, item["encoding"], content, codec))
        if len(content) != item["bytes"]:
            resized[PurePosixPath(item["path"]).name.casefold()] = (item["bytes"], len(content))
        report["changed"].append(dict(path=item["path"], encoding=item["encoding"], bytes=len(content)))
    template = next((e for e in entries if not e.directory), None)
    for path in sorted(files_dir.rglob("*")):
        if any(path == n or n in path.parents for n in nested_dirs) or path.is_dir():
            continue
        relative = path.relative_to(files_dir).as_posix()
        if relative in known:
            continue
        require("/" not in relative, f"new files can only be added at the top level: {relative}")
        fat.add(relative, xor38(path.read_bytes()), template)
        report["added"].append(relative)
    entries = fat.walk()
    trailer = package.trailer
    if "manifest" in manifest:
        database = (directory / manifest["manifest"]["file"]).read_bytes()
        present = {PurePosixPath(e.path).name.casefold() for e in entries if not e.directory}
        database, changes = sync_manifest(database, resized, present)
        report["manifest_changes"] = changes
        if database != package.manifest():
            trailer = encode_fwu(package.trailer, database)
            report["manifest_reencrypted"] = True
    if not any(report[k] for k in ("changed", "added", "deleted")) and trailer == package.trailer:
        return raw, report
    data = package.build(entries, trailer, package.stored_size)
    verify(data, directory, manifest)
    return data, report


def verify(data, directory, manifest):
    """Decode the rebuilt package again and compare every file with the directory."""
    check = Package.parse(data)
    entries = check.fat.walk()
    codec = flash_codec(check.fat, entries)
    for e in entries:
        if e.directory:
            continue
        content = read_member(check.fat, e, codec)[0]
        disk = directory / "files" / PurePosixPath(e.path)
        nested = disk.with_name(disk.name + NESTED_SUFFIX)
        if content.startswith(ACTIONS_MAGIC) and nested.is_dir():
            continue
        require(disk.read_bytes() == content, f"rebuilt {e.path} does not decode to the directory's file")
    if "manifest" in manifest:
        _open_sqlite(check.manifest()).close()
