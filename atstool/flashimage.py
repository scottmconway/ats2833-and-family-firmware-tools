"""ATS283x SPI-NOR flash images: cipher, region detection, sdfs, and decode/repack of a decoded directory.

Encrypted regions use c = A*p XOR K over GF(2) per 32-byte block (little-endian 256-bit vectors). A is shared
by the Actions SDK builds we have seen (data/actions-cipher-matrix.json); K is the board's ciphertext of a zero
block, stored at flash 0x40-0x5F. mbrec is raw cipher blocks; zephyr and sdfs are 34-byte records
(32 cipher bytes + 2 check bytes), where the check bytes are an affine GF(2) function of the cipher block that
is learned from the image itself. The last two 64 KiB blocks hold plaintext factory properties and NVRAM.
"""

import hashlib
import json
import struct
from pathlib import Path

from . import factory
from .crypto import require

MATRIX = Path(__file__).with_name("data") / "actions-cipher-matrix.json"
MATRIX_SHA256 = "31d5f7c134d17f342b7fb7bbf2f9a89870c0d2d8c2fb06e4ca680729b2b075b2"
KEY_SLICE = slice(0x40, 0x60)
BLOCK, RECORD = 32, 34
ERASE_BLOCK = 0x10000
MBREC = (0x0, 0x1000)
SDFS_ALIGN = 64
HEADER = ENTRY = 32


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _apply(columns, vector):
    out, k = 0, 0
    while vector:
        if vector & 1:
            out ^= columns[k]
        vector >>= 1
        k += 1
    return out


def _reduce(basis, vector, tag):
    while vector:
        high = vector.bit_length() - 1
        if high not in basis:
            return vector, tag
        vector ^= basis[high][0]
        tag ^= basis[high][1]
    return 0, tag


def _inverse(columns):
    basis = {}
    for k, column in enumerate(columns):
        vector, tag = _reduce(basis, column, 1 << k)
        require(vector != 0, "cipher matrix is singular")
        basis[vector.bit_length() - 1] = (vector, tag)
    for high in sorted(basis):
        vector, tag = basis[high]
        for low in range(high):
            if vector >> low & 1:
                vector ^= basis[low][0]
                tag ^= basis[low][1]
        basis[high] = (vector, tag)
    return [basis[k][1] for k in range(256)]


def load_matrix(path=MATRIX):
    raw = Path(path).read_bytes()
    require(sha256(raw) == MATRIX_SHA256, f"{path} is not the expected cipher matrix")
    return [int.from_bytes(bytes.fromhex(c), "little") for c in json.loads(raw)["columns"]]


class Codec:
    """Block cipher for one board (key from the image) plus the record check-byte map once learned."""

    def __init__(self, image, columns=None):
        self.columns = columns or load_matrix()
        self.inverse = _inverse(self.columns)
        self.key = int.from_bytes(image[KEY_SLICE], "little")
        self.check = {}

    def decrypt(self, block):
        return _apply(self.inverse, int.from_bytes(block, "little") ^ self.key).to_bytes(32, "little")

    def encrypt(self, block):
        return (_apply(self.columns, int.from_bytes(block, "little")) ^ self.key).to_bytes(32, "little")

    def learn_check(self, records):
        for cipher, tag in records:
            vector = int.from_bytes(cipher, "little") | 1 << 256
            vector, tag = _reduce(self.check, vector, int.from_bytes(tag, "little"))
            if vector:
                self.check[vector.bit_length() - 1] = (vector, tag)
            else:
                require(not tag, "record check bytes are not an affine function of the ciphertext")
        require(len(self.check) == 257, f"check-byte map underdetermined (rank {len(self.check)})")

    def check_bytes(self, cipher):
        vector, tag = _reduce(self.check, int.from_bytes(cipher, "little") | 1 << 256, 0)
        require(vector == 0, "check-byte map not learned")
        return tag.to_bytes(2, "little")

    def record(self, plain):
        cipher = self.encrypt(plain)
        return cipher + self.check_bytes(cipher)


def word_sum(data):
    return sum(struct.unpack_from(f"<{len(data) // 4}I", data)) & 0xFFFFFFFF


def find_sdfs(image, codec):
    """Flash offset of the sdfs header record (4 KiB aligned), found by decrypting candidate blocks."""
    for base in range(0x1000, len(image) - RECORD, 0x1000):
        if codec.decrypt(image[base:base + BLOCK])[:12] == b"sdfs.bin\0\0\0\0":
            return base
    raise ValueError("no sdfs header found; not an ATS283x flash image or a different cipher key layout")


def find_zephyr(image, codec, limit):
    for base in range(0x1000, limit, 0x1000):
        if codec.decrypt(image[base:base + BLOCK])[:8] == b"ACTHHTCA":
            return base
    raise ValueError("no zephyr (ACTH) header found before sdfs")


class Flash:
    """A decrypted view of a full flash image."""

    def __init__(self, image, columns=None):
        image = bytes(image)
        size = len(image)
        require(size >= 0x80000 and size & (size - 1) == 0, f"{size} bytes is not a flash-chip-sized image")
        self.image = image
        self.codec = Codec(image, columns)
        self.sdfs_base = find_sdfs(image, self.codec)
        head = self.codec.decrypt(image[self.sdfs_base:self.sdfs_base + BLOCK])
        total = struct.unpack_from("<I", head, 16)[0]
        require(total % BLOCK == 0 and self.sdfs_base + total // BLOCK * RECORD <= size,
                f"implausible sdfs size {total:#x}")
        records = [(image[o:o + BLOCK], image[o + BLOCK:o + RECORD])
                   for o in range(self.sdfs_base, self.sdfs_base + total // BLOCK * RECORD, RECORD)]
        self.codec.learn_check(records)
        self.sdfs = b"".join(self.codec.decrypt(cipher) for cipher, _ in records)
        for i, (cipher, tag) in enumerate(records):
            require(self.codec.check_bytes(cipher) == tag, f"sdfs record {i} fails its check bytes")
        self.entries, self.directory_end = parse_sdfs(self.sdfs)
        self.sdfs_end = self.sdfs_base + total // BLOCK * RECORD
        self.zephyr_base = find_zephyr(image, self.codec, self.sdfs_base)
        self.zephyr, self.zephyr_end = self._records(self.zephyr_base, self.sdfs_base)
        self.mbrec = b"".join(self.codec.decrypt(image[o:o + BLOCK]) for o in range(*MBREC, BLOCK))
        self.factory_base = size - 2 * ERASE_BLOCK
        self.nvram_base = size - ERASE_BLOCK

    def _records(self, base, limit):
        out, offset = [], base
        while offset + RECORD <= limit:
            cipher, tag = self.image[offset:offset + BLOCK], self.image[offset + BLOCK:offset + RECORD]
            if self.codec.check_bytes(cipher) != tag:
                break
            out.append(self.codec.decrypt(cipher))
            offset += RECORD
        return b"".join(out), offset

    def files(self):
        return {name: self.sdfs[e["offset"]:e["offset"] + e["size"]] for name, e in self.entries.items()}

    def sdfs_blocks(self):
        """64 KiB erase blocks that hold this image's sdfs, from its first block to the block holding its end."""
        start = self.sdfs_base & ~(ERASE_BLOCK - 1)
        end = (self.sdfs_end + ERASE_BLOCK - 1) & ~(ERASE_BLOCK - 1)
        return range(start, end, ERASE_BLOCK)

    def factory(self):
        return self.image[self.factory_base:self.factory_base + ERASE_BLOCK]

    def nvram(self):
        return self.image[self.nvram_base:self.nvram_base + ERASE_BLOCK]


def parse_sdfs(plain):
    """sdfs: 32-byte header (name 'sdfs.bin', count, total, 0, directory word-sum, data word-sum), then
    32-byte entries (name[12], offset, size, 8 zero bytes, file word-sum), then 64-byte-aligned file data."""
    require(plain[:12] == b"sdfs.bin\0\0\0\0", "no sdfs header")
    count, total, _, dir_sum, data_sum = struct.unpack_from("<IIIII", plain, 12)
    require(total <= len(plain), "sdfs total exceeds its data")
    entries = {}
    for i in range(count):
        at = HEADER + i * ENTRY
        name = plain[at:at + 12].split(b"\0")[0].decode("ascii")
        offset, size = struct.unpack_from("<II", plain, at + 12)
        checksum = struct.unpack_from("<I", plain, at + 28)[0]
        require(name and name not in entries and offset + size <= total, f"bad sdfs entry {i}")
        entries[name] = dict(index=i, offset=offset, size=size, checksum=checksum)
    end = HEADER + count * ENTRY
    require(word_sum(plain[HEADER:end]) == dir_sum and word_sum(plain[end:total]) == data_sum,
            "sdfs header checksums do not match")
    for name, e in entries.items():
        body = plain[e["offset"]:e["offset"] + e["size"]]
        require(word_sum(body[:len(body) // 4 * 4]) == e["checksum"], f"{name} checksum mismatch")
    return entries, end


def build_sdfs(entries, files):
    """A fresh sdfs: directory in the original index order, data in the original offset order, every file
    64-byte aligned and zero padded. Extra gaps between original files are not retained."""
    names = sorted(entries, key=lambda n: entries[n]["index"])
    end = HEADER + len(names) * ENTRY
    cursor = -(-end // SDFS_ALIGN) * SDFS_ALIGN
    placed = {}
    for name in sorted(entries, key=lambda n: entries[n]["offset"]):
        placed[name] = cursor
        cursor = -(-(cursor + len(files[name])) // SDFS_ALIGN) * SDFS_ALIGN
    plain = bytearray(cursor)
    for i, name in enumerate(names):
        data = files[name]
        plain[placed[name]:placed[name] + len(data)] = data
        at = HEADER + i * ENTRY
        plain[at:at + 12] = name.encode("ascii").ljust(12, b"\0")
        struct.pack_into("<II", plain, at + 12, placed[name], len(data))
        struct.pack_into("<I", plain, at + 28, word_sum(data[:len(data) // 4 * 4]))
    plain[:12] = b"sdfs.bin\0\0\0\0"
    struct.pack_into("<IIIII", plain, 12, len(names), cursor, 0, word_sum(plain[HEADER:end]),
                     word_sum(plain[end:cursor]))
    return bytes(plain)


def replace_in_place(plain, entries, name, data):
    """sdfs with NAME's bytes replaced where it already sits (the rest of its slot zeroed); None if it doesn't fit."""
    entry = entries[name]
    total = struct.unpack_from("<I", plain, 16)[0]
    limit = min([e["offset"] for e in entries.values() if e["offset"] > entry["offset"]] + [total])
    if not data or entry["offset"] + len(data) > limit:
        return None
    new = bytearray(plain)
    new[entry["offset"]:entry["offset"] + entry["size"]] = bytes(entry["size"])
    new[entry["offset"]:entry["offset"] + len(data)] = data
    at = HEADER + entry["index"] * ENTRY
    end = HEADER + len(entries) * ENTRY
    struct.pack_into("<II", new, at + 12, entry["offset"], len(data))
    struct.pack_into("<I", new, at + 28, word_sum(data[:len(data) // 4 * 4]))
    struct.pack_into("<I", new, 24, word_sum(new[HEADER:end]))
    struct.pack_into("<I", new, 28, word_sum(new[end:total]))
    return bytes(new)


def _tail_end(end):
    """Encrypted regions end with a 34-byte end-marker record (check bytes deliberately wrong), then zero
    padding up to the next 512-byte boundary; erased flash (0xFF) follows."""
    return -(-(end + RECORD) // 512) * 512


def write_sdfs(flash, plain, limit):
    """A copy of the image with sdfs PLAIN encrypted in place (only changed records rewritten). If the end moves,
    the end marker and its zero padding move with it and freed space is erased to 0xFF. LIMIT is the first flash
    offset the new sdfs (with its end marker) may not reach."""
    image = bytearray(flash.image)
    end = flash.sdfs_base + len(plain) // BLOCK * RECORD
    require(_tail_end(end) <= limit, f"sdfs needs flash up to {_tail_end(end):#x}; only {limit:#x} is available")
    for i in range(len(plain) // BLOCK):
        block = plain[i * BLOCK:(i + 1) * BLOCK]
        if block != flash.sdfs[i * BLOCK:(i + 1) * BLOCK]:
            o = flash.sdfs_base + i * RECORD
            image[o:o + RECORD] = flash.codec.record(block)
    if end != flash.sdfs_end:
        marker = flash.image[flash.sdfs_end:flash.sdfs_end + RECORD]
        old_tail = _tail_end(flash.sdfs_end)
        image[end:_tail_end(end)] = marker + bytes(_tail_end(end) - end - RECORD)
        if old_tail > _tail_end(end):
            image[_tail_end(end):old_tail] = b"\xff" * (old_tail - _tail_end(end))
    return bytes(image)


def sdfs_limit(flash):
    """sdfs may grow only inside the 64 KiB blocks it already occupies, which must be erased after its end marker."""
    limit = flash.sdfs_blocks().stop
    marker = flash.image[flash.sdfs_end:flash.sdfs_end + RECORD]
    tail = _tail_end(flash.sdfs_end)
    require(len(marker) == RECORD and flash.codec.check_bytes(marker[:BLOCK]) != marker[BLOCK:]
            and not any(flash.image[flash.sdfs_end + RECORD:tail]), "sdfs end marker/padding not as expected")
    require(set(flash.image[tail:limit]) <= {0xFF}, "unexpected data after sdfs inside its last erase block")
    return limit


# ---- decoded directory ----

FLASH_MANIFEST = "flash.json"
SOURCE = "source.bin"


def decode(image, out: Path):
    flash = Flash(image)
    out.mkdir(parents=True, exist_ok=False)
    (out / SOURCE).write_bytes(flash.image)
    (out / "sdfs").mkdir()
    regions = {
        "mbrec.bin": (MBREC, flash.mbrec),
        "zephyr.bin": ((flash.zephyr_base, flash.zephyr_end), flash.zephyr),
        "factory-properties.bin": ((flash.factory_base, flash.factory_base + ERASE_BLOCK), flash.factory()),
        "nvram.bin": ((flash.nvram_base, flash.nvram_base + ERASE_BLOCK), flash.nvram()),
    }
    manifest = dict(
        format="ats283x-flash", source=SOURCE, source_sha256=sha256(flash.image), flash_bytes=len(flash.image),
        cipher_key_hex=flash.image[KEY_SLICE].hex(), regions={},
        sdfs=dict(flash_base=f"{flash.sdfs_base:#08x}", flash_end=f"{flash.sdfs_end:#08x}",
                  bytes=len(flash.sdfs), files={}),
    )
    for name, ((start, end), data) in regions.items():
        (out / name).write_bytes(data)
        manifest["regions"][name] = dict(flash=f"{start:#08x}-{end:#08x}", bytes=len(data), sha256=sha256(data))
    for name, data in flash.files().items():
        (out / "sdfs" / name).write_bytes(data)
        e = flash.entries[name]
        manifest["sdfs"]["files"][name] = dict(index=e["index"], offset=e["offset"], bytes=e["size"],
                                               sha256=sha256(data))
    try:
        manifest["factory_properties"] = {n: v.decode("ascii", "replace")
                                          for _, n, v in factory.parse(flash.image)["records"]}
    except ValueError as error:
        manifest["factory_properties_error"] = str(error)
    (out / FLASH_MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def repack(directory: Path):
    """Rebuild a full image from a decoded directory. Only sdfs files and factory-properties.bin may change."""
    manifest = json.loads((directory / FLASH_MANIFEST).read_text())
    source = (directory / manifest["source"]).read_bytes()
    require(sha256(source) == manifest["source_sha256"], f"{manifest['source']} does not match {FLASH_MANIFEST}")
    flash = Flash(source)
    fixed = {"mbrec.bin": flash.mbrec, "zephyr.bin": flash.zephyr, "nvram.bin": flash.nvram()}
    for name, original in fixed.items():
        require((directory / name).read_bytes() == original,
                f"{name} was changed; only sdfs/ files and factory-properties.bin can be repacked")
    files = {p.name: p.read_bytes() for p in (directory / "sdfs").iterdir() if p.is_file()}
    require(set(files) == set(flash.entries),
            "sdfs/ must hold exactly the original file names (adding or removing files is not supported): "
            f"missing {sorted(set(flash.entries) - set(files))}, extra {sorted(set(files) - set(flash.entries))}")
    for name, data in files.items():
        require(data, f"sdfs/{name} is empty")
    original = flash.files()
    changed = sorted(n for n in files if files[n] != original[n])
    report = dict(changed_sdfs_files=changed, sdfs_layout="unchanged")
    image = flash.image
    if changed:
        plain = flash.sdfs
        for name in changed:
            plain = replace_in_place(plain, flash.entries, name, files[name]) if plain else None
        if plain is None:
            plain = build_sdfs(flash.entries, files)
            report["sdfs_layout"] = "rebuilt (a file outgrew its slot; later files moved)"
        else:
            report["sdfs_layout"] = "in place"
        image = write_sdfs(flash, plain, sdfs_limit(flash))
        check = Flash(image)
        require(check.files() == files, "repacked sdfs does not decode to the directory's files")
    new_factory = (directory / "factory-properties.bin").read_bytes()
    require(len(new_factory) == ERASE_BLOCK, "factory-properties.bin must stay one 64 KiB block")
    if new_factory != flash.factory():
        patched = bytearray(image)
        patched[flash.factory_base:flash.factory_base + ERASE_BLOCK] = new_factory
        image = bytes(patched)
        factory.parse(image)
        report["factory_properties"] = "changed (NVRG CRC verified)"
    report["changed_erase_blocks"] = changed_blocks(flash.image, image)
    return image, report


def changed_blocks(before, after):
    return [f"{o:#08x}" for o in range(0, len(before), ERASE_BLOCK)
            if before[o:o + ERASE_BLOCK] != after[o:o + ERASE_BLOCK]]
