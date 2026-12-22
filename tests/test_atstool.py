"""Offline tests on synthetic data. Optional real-file checks: set ATSTOOL_FW=<path to a vendor .fw package>
and/or ATSTOOL_FLASH=<path to a flash dump>."""

import json
import os
import random
import runpy
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from atstool import acttest, aota, factory, flashimage, package, usb  # noqa: E402
from atstool.crypto import xor38  # noqa: E402

SIZE = 0x80000
ZEPHYR, SDFS = 0x11000, 0x20000


def synthetic_flash(seed=1, files=None):
    rng = random.Random(seed)
    columns = flashimage.load_matrix()
    key = rng.randbytes(32)
    image = bytearray(b"\xff" * SIZE)
    image[0x40:0x60] = key
    codec = flashimage.Codec(image, columns)
    check = [rng.getrandbits(16) for _ in range(257)]
    tag = lambda cipher: flashimage._apply(check, int.from_bytes(cipher, "little") | 1 << 256).to_bytes(2, "little")

    def records(plain, at):
        for i in range(0, len(plain), 32):
            cipher = codec.encrypt(plain[i:i + 32])
            image[at:at + 34] = cipher + tag(cipher)
            at += 34

    mbrec = bytearray(rng.randbytes(0x1000))
    mbrec[0x40:0x60] = bytes(32)
    for i in range(0, 0x1000, 32):
        image[i:i + 32] = codec.encrypt(mbrec[i:i + 32])
    records(b"ACTHHTCA" + rng.randbytes(32 * 40 - 8), ZEPHYR)
    files = files or {f"f{i}.act": rng.randbytes(rng.randrange(500, 3000)) for i in range(8)}
    entries = {n: dict(index=i, offset=i) for i, n in enumerate(files)}
    sdfs = flashimage.build_sdfs(entries, files)
    records(sdfs, SDFS)
    end = SDFS + len(sdfs) // 32 * 34
    marker = codec.encrypt(bytes(32))
    bad = bytes(b ^ 1 for b in tag(marker))
    image[end:flashimage._tail_end(end)] = marker + bad + bytes(flashimage._tail_end(end) - end - 34)
    image = factory.build(image, [(0x1234, "BT_NAME", b"Speaker"), (0x5678, "BT_LE_NAME", b"Speaker_LE")], 1, 0x1000)
    image = bytearray(image)
    image[SIZE - 0x10000:SIZE - 0xF000] = rng.randbytes(0x1000)  # NVRAM
    return bytes(image), files


def check_compact_sdfs(test, entries, files):
    rebuilt = flashimage.build_sdfs(entries, files)
    parsed, cursor = flashimage.parse_sdfs(rebuilt)  # Checks directory, data and per-file checksums.
    test.assertEqual(list(parsed), sorted(entries, key=lambda name: entries[name]["index"]))
    for name in sorted(entries, key=lambda name: entries[name]["offset"]):
        entry = parsed[name]
        aligned = (cursor + 63) & ~63
        test.assertEqual(entry["offset"], aligned, name)
        test.assertEqual(rebuilt[cursor:aligned], bytes(aligned - cursor), name)
        cursor = aligned + entry["size"]
        test.assertEqual(rebuilt[aligned:cursor], files[name], name)
    test.assertEqual(rebuilt[cursor:], bytes(-cursor % 64))


class FlashTests(unittest.TestCase):
    def test_decode_repack(self):
        image, files = synthetic_flash()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = flashimage.decode(image, out)
            self.assertEqual(int(manifest["sdfs"]["flash_base"], 16), SDFS)
            self.assertEqual(manifest["factory_properties"]["BT_NAME"], "Speaker")
            self.assertEqual(flashimage.repack(out)[0], image)

            (out / "sdfs" / "f3.act").write_bytes(b"x" * 100)
            new, report = flashimage.repack(out)
            self.assertEqual(report["sdfs_layout"], "in place")
            self.assertEqual(flashimage.Flash(new).files()["f3.act"], b"x" * 100)

            (out / "sdfs" / "f0.act").write_bytes(b"y" * 20000)
            new, report = flashimage.repack(out)
            self.assertTrue(report["sdfs_layout"].startswith("rebuilt"))
            got = flashimage.Flash(new).files()
            self.assertEqual(got["f0.act"], b"y" * 20000)
            self.assertEqual(got["f5.act"], files["f5.act"])
            check = flashimage.Flash(new)
            flashimage.sdfs_limit(check)  # end marker moved, padding zeroed, rest erased

            (out / "sdfs" / "f0.act").write_bytes(b"y" * 0x60000)
            with self.assertRaisesRegex(ValueError, "only"):
                flashimage.repack(out)

    def test_repack_refuses_firmware_changes(self):
        image, _ = synthetic_flash()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            flashimage.decode(image, out)
            (out / "zephyr.bin").write_bytes(b"patched")
            with self.assertRaisesRegex(ValueError, "zephyr.bin was changed"):
                flashimage.repack(out)

    def test_relayout_reproduces_original(self):
        image, _ = synthetic_flash()
        flash = flashimage.Flash(image)
        self.assertEqual(flashimage.build_sdfs(flash.entries, flash.files()), flash.sdfs)

    def test_rebuild_compacts_gaps_without_reordering_directory_or_data(self):
        entries = {"first.act": {"index": 1, "offset": 128},
                   "second.act": {"index": 0, "offset": 384}}
        check_compact_sdfs(self, entries, {"first.act": b"12345", "second.act": b"abcdefgh"})

    def test_factory_set(self):
        image, _ = synthetic_flash()
        patched = factory.set_values(image, {"BT_NAME": b"Kitchen"})
        self.assertEqual(factory.parse(patched)["records"][0][1:], ("BT_NAME", b"Kitchen"))
        with self.assertRaises(ValueError):
            factory.set_values(image, {"NEW_NAME": b"x"})


class PlanTests(unittest.TestCase):
    def test_plan(self):
        current, _ = synthetic_flash()
        flash = flashimage.Flash(current)
        plain = flashimage.replace_in_place(flash.sdfs, flash.entries, "f2.act", b"z" * 64)
        new = bytearray(flashimage.write_sdfs(flash, plain, flashimage.sdfs_limit(flash)))
        new[SIZE - 0x10000] ^= 1  # NVRAM drift is ignored
        target, blocks, notes = usb.plan_write(current, bytes(new))
        self.assertEqual(blocks, [SDFS])
        self.assertEqual(len(notes), 1)
        self.assertEqual(target[SIZE - 0x10000:], current[SIZE - 0x10000:])

        bad = bytearray(new)
        bad[ZEPHYR + 100] ^= 1
        with self.assertRaisesRegex(ValueError, "outside sdfs"):
            usb.plan_write(current, bytes(bad))
        named = factory.set_values(current, {"BT_NAME": b"Kitchen"})
        with self.assertRaisesRegex(ValueError, "allow-factory-write"):
            usb.plan_write(current, named)
        self.assertEqual(usb.plan_write(current, named, True)[1], [SIZE - 0x20000])
        other, _ = synthetic_flash(seed=2)
        with self.assertRaisesRegex(ValueError, "different device"):
            usb.plan_write(current, other)


class FakeAdfu:
    """Emulates the ADFU mask ROM, the helper's sector commands and the flash chip."""

    def __init__(self, flash, base=usb.HELPER_ADDRESS):
        self.flash, self.ram, self.pending, self.started, self.log = bytearray(flash), bytearray(0x80000), None, False, []
        self.base, self.executed = base, None
        self.out_queue = bytearray()

    def write(self, endpoint, data, timeout):
        data = bytes(data)
        if self.pending:
            self._run(*self.pending, data)
            self.pending = None
            return len(data)
        signature, _, transfer, flags, _, _, cb = struct.unpack("<4sIIBBB16s", data)
        assert signature == b"USBC" and cb[0] == 0xCD
        sub, length, address = struct.unpack_from("<BxxxII", cb[1:] + b"\0")
        self.log.append(sub)
        if transfer and not flags & 0x80:
            self.pending = (sub, length, address)
        else:
            self._run(sub, length, address, None)
        return len(data)

    def _run(self, sub, length, address, payload):
        reply = b""
        if sub == 0x13:
            self.ram[address - self.base:address - self.base + len(payload)] = payload
        elif sub == 0x93:
            reply = bytes(self.ram[address - self.base:address - self.base + length]) if address >= self.base else b""
        elif sub == 0x20:
            self.started, self.executed = True, address
        elif sub == 0x15:
            reply = bytes(4) + bytes.fromhex("c8401300") + bytes(504)  # 2^0x13 = 512 KiB
        elif sub == 0x90:
            reply = bytes(self.flash[address * 512:(address + length) * 512])
        elif sub == 0x17:
            self.flash[address * 512:(address + length) * 512] = b"\xff" * length * 512
        elif sub == 0x10 and address != usb.DISCARD_SECTOR:
            span = slice(address * 512, (address + length) * 512)
            assert set(self.flash[span]) == {0xFF}, "write to unerased flash"
            self.flash[span] = payload
        elif sub == 0x30:
            block, size, crc = struct.unpack("<III", payload)
            assert zlib.crc32(self.flash[block:block + size]) == crc
        if sub in (0x16, 0x15, 0x14, 0x90, 0x17, 0x10, 0x30):
            assert self.started, "helper command before execute"
        self.out_queue += reply + struct.pack("<4sIIB", b"USBS", 0, 0, 0)

    def read(self, endpoint, size, timeout):
        chunk = bytes(self.out_queue[:size])
        del self.out_queue[:size]
        return chunk


class UsbTests(unittest.TestCase):
    def setUp(self):
        self.helper = random.Random(7).randbytes(9536)  # the fake device only checks the upload round-trips
        self.orig = usb.TESTED_JEDEC
        usb.TESTED_JEDEC = {"c8401300": "fake 512 KiB"}

    def tearDown(self):
        usb.TESTED_JEDEC = self.orig

    def test_dump_and_write(self):
        current, _ = synthetic_flash()
        device = FakeAdfu(current)
        link = usb.Link(device, 2, 0x81)
        info, identity = usb.start_helper(link, self.helper)
        self.assertEqual(identity["capacity_bytes"], SIZE)
        self.assertEqual(device.ram[:len(self.helper)], self.helper)
        self.assertEqual(usb.read_flash_twice(link, info, SIZE), current)

        flash = flashimage.Flash(current)
        files = flash.files()
        files["f1.act"] = b"q" * 9000
        new = flashimage.write_sdfs(flash, flashimage.build_sdfs(flash.entries, files), flashimage.sdfs_limit(flash))
        new = factory.set_values(new, {"BT_NAME": b"Kitchen"})
        target, blocks, _ = usb.plan_write(current, new, allow_factory=True)
        device.log.clear()
        results = usb.write_blocks(link, info, current, target, blocks)
        self.assertEqual(bytes(device.flash), new)
        self.assertEqual([r["block"] for r in results], [f"{b:#08x}" for b in sorted(blocks, reverse=True)])
        self.assertEqual(device.log[:8], [0x14, 0x90, 0x17, 0x10, 0x30, 0x90, 0x10, 0x14])
        self.assertTrue(all(r["written"] for r in results))
        self.assertFalse(any(r["written"] for r in usb.write_blocks(link, info, current, target, blocks)))

    def test_helper_address_and_checks(self):
        current, _ = synthetic_flash()
        device = FakeAdfu(current, base=0x70000)
        usb.start_helper(usb.Link(device, 2, 0x81), self.helper, 0x70000)
        self.assertEqual(device.executed, 0x70000)
        self.assertEqual(device.ram[:len(self.helper)], self.helper)
        self.assertIn("not one atstool was tested with", usb.check_helper(self.helper, 0x69000))
        with self.assertRaisesRegex(ValueError, "MIPS"):
            usb.start_helper(usb.Link(FakeAdfu(current), 2, 0x81), self.helper, 0xBFC38000)

    def test_write_refuses_changed_block(self):
        current, _ = synthetic_flash()
        device = FakeAdfu(current)
        link = usb.Link(device, 2, 0x81)
        info, _ = usb.start_helper(link, self.helper)
        target = bytearray(current)
        target[SDFS + 5] ^= 1
        device.flash[SDFS + 7] ^= 1
        with self.assertRaisesRegex(ValueError, "changed since it was read"):
            usb.write_blocks(link, info, current, bytes(target), [SDFS])


def synthetic_package(files):
    """A minimal Actions package: header + FAT32 volume (512-byte clusters) holding xor38 files, no trailer."""
    bps, reserved, fat_sectors = 512, 32, 8
    boot = bytearray(bps)
    boot[:12] = package.FAT_OEM
    struct.pack_into("<HBHB", boot, 11, bps, 1, reserved, 2)
    struct.pack_into("<I", boot, 32, 4096)
    struct.pack_into("<I", boot, 36, fat_sectors)
    struct.pack_into("<I", boot, 44, 2)
    image = boot + bytes((reserved - 1) * bps + 2 * fat_sectors * bps + bps)
    fat = package.FatImage(image)
    fat.set(0, 0x0FFFFFF8)
    fat.set(1, 0x0FFFFFFF)
    fat.set(2, package.EOC)
    for name, data in files.items():
        fat.add(name, xor38(data), None)
    pkg = package.Package(b"", False, fat, b"")
    return pkg.build(fat.walk(), b"", 0)


class PackageTests(unittest.TestCase):
    def test_roundtrip_and_edits(self):
        files = {"zephyr.bin": os.urandom(3000), "sdfs.bin": os.urandom(1500), "FIRMWARE": b"US282A"}
        raw = synthetic_package(files)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = package.decode(raw, out)
            self.assertEqual({f["path"] for f in manifest["files"]}, set(files))
            self.assertEqual((out / "files" / "sdfs.bin").read_bytes(), files["sdfs.bin"])
            self.assertEqual(package.repack(out)[0], raw)

            (out / "files" / "zephyr.bin").write_bytes(b"a" * 9000)
            (out / "files" / "sdfs.bin").write_bytes(b"b" * 100)
            (out / "files" / "FIRMWARE").unlink()
            (out / "files" / "extra.txt").write_bytes(b"new file")
            data, report = package.repack(out)
            self.assertEqual(report["deleted"], ["FIRMWARE"])
            self.assertEqual(report["added"], ["extra.txt"])
            out2 = Path(tmp) / "e"
            package.decode(data, out2)
            got = {p.name: p.read_bytes() for p in (out2 / "files").iterdir()}
            self.assertEqual(got, {"zephyr.bin": b"a" * 9000, "sdfs.bin": b"b" * 100, "extra.txt": b"new file"})

    def test_xor_wrapped_and_nested(self):
        inner = synthetic_package({"a.bin": b"inner"})
        raw = xor38(synthetic_package({"inner.fw": inner, "b.bin": b"outer"}))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = package.decode(raw, out)
            self.assertTrue(manifest["outer_xor38"])
            self.assertEqual((out / "files" / "inner.fw.d" / "files" / "a.bin").read_bytes(), b"inner")
            (out / "files" / "inner.fw.d" / "files" / "a.bin").write_bytes(b"changed")
            data, report = package.repack(out)
            self.assertIn("inner.fw", report["nested"])
            package.decode(data, Path(tmp) / "e")
            self.assertEqual((Path(tmp) / "e" / "files" / "inner.fw.d" / "files" / "a.bin").read_bytes(), b"changed")


    def test_flash_cipher_layer(self):
        image, _ = synthetic_flash()
        flash = flashimage.Flash(image)
        zephyr_cipher = image[ZEPHYR:flash.zephyr_end]
        sdfs_cipher = image[SDFS:flash.sdfs_end]
        mbrec = b"ACTHHTCA" + flash.mbrec[8:]
        mbrec_cipher = b"".join(flash.codec.encrypt(mbrec[i:i + 32]) for i in range(0, len(mbrec), 32))
        raw = synthetic_package({"mbrec.bin": mbrec_cipher, "zephyr.bin": zephyr_cipher,
                                 "sdfs.bin": sdfs_cipher, "nvram.bin": b"NVSR" + bytes(60)})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = package.decode(raw, out)
            encodings = {f["path"]: f["encoding"] for f in manifest["files"]}
            self.assertEqual(encodings, {"mbrec.bin": "xor38+flash-blocks", "zephyr.bin": "xor38+flash-records",
                                         "sdfs.bin": "xor38+flash-records", "nvram.bin": "xor38"})
            self.assertEqual((out / "files" / "mbrec.bin").read_bytes(), mbrec)
            self.assertEqual((out / "files" / "sdfs.bin").read_bytes(), flash.sdfs)
            self.assertEqual(package.repack(out)[0], raw)

            plain = flashimage.replace_in_place(flash.sdfs, flash.entries, "f2.act", b"z" * 64)
            (out / "files" / "sdfs.bin").write_bytes(plain)
            data, report = package.repack(out)
            self.assertEqual([c["path"] for c in report["changed"]], ["sdfs.bin"])
            package.decode(data, Path(tmp) / "e")
            self.assertEqual((Path(tmp) / "e" / "files" / "sdfs.bin").read_bytes(), plain)
            check = json.loads((Path(tmp) / "e" / package.PACKAGE_MANIFEST).read_text())
            sdfs_item = next(f for f in check["files"] if f["path"] == "sdfs.bin")
            self.assertEqual(sdfs_item["check_bytes"], "all records consistent")

    def test_unreadable_nested_package_is_kept_as_file(self):
        broken = package.ACTIONS_MAGIC + struct.pack("<I", 1 << 20) + bytes(600)
        raw = synthetic_package({"inner.fw": broken})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            item, = package.decode(raw, out)["files"]
            self.assertIn("nested_package_error", item)
            self.assertEqual((out / "files" / "inner.fw").read_bytes(), broken)
            self.assertEqual(package.repack(out)[0], raw)


class ActTestTests(unittest.TestCase):
    def test_roundtrip_and_edit(self):
        files = {"fw_maker.cfg": b"cfg" * 100, "param.bin": bytes(range(256)) * 2, "attdfu.fw":
                 synthetic_package({"a.bin": b"inner"})}
        members = [dict(name=n, offset=i, word_a=0, word_b=0x61000 * (n == "param.bin")) for i, n in enumerate(files)]
        raw = acttest.build(members, files, pad=0xFF)
        self.assertEqual(acttest.parse(raw)[1], dict(pad_byte="0xff", version="0x1000000", total_size_ok=True,
                                                     header_crc_ok=True, data_crc_ok=True))
        # param.bin (0x400-0x600, an exact sector multiple) is followed by a whole 0xFF padding sector
        self.assertEqual([m["offset"] for m in acttest.parse(raw)[0]], [0x200, 0x400, 0x800])
        self.assertEqual(set(raw[0x600:0x800]), {0xFF})
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = acttest.decode(raw, out)
            self.assertEqual(manifest["members"][2]["nested_package"], "attdfu.fw.d")
            self.assertEqual(acttest.repack(out)[0], raw)
            (out / "files" / "attdfu.fw.d" / "files" / "a.bin").write_bytes(b"changed")
            (out / "files" / "fw_maker.cfg").write_bytes(b"new cfg")
            data, report = acttest.repack(out)
            self.assertEqual({c["name"] for c in report["changed"]}, {"attdfu.fw", "fw_maker.cfg"})
            members, checks = acttest.parse(data)
            self.assertTrue(all(checks[k] for k in ("header_crc_ok", "data_crc_ok", "total_size_ok")))
            self.assertTrue(all(m["crc_ok"] for m in members))
            self.assertEqual(members[1]["word_b"], 0x61000)
            acttest.decode(data, Path(tmp) / "e")
            self.assertEqual((Path(tmp) / "e" / "files" / "attdfu.fw.d" / "files" / "a.bin").read_bytes(), b"changed")


def synthetic_aota(files):
    """An AOTA image laid out like the SDK's build_ota_image.py (header CRC without the version blocks)."""
    directory, data, offset = b"", b"", 0x400
    for name, body in files.items():
        directory += struct.pack("<12s4xII4xI", name.encode(), offset, len(body), zlib.crc32(body))
        pad = -len(body) % 512
        data += body + bytes(pad)
        offset += len(body) + pad
    directory = directory.ljust(0x200, b"\0")
    head = struct.pack("<4sIHHHHHHII", b"AOTA", 0, 0x100, 0x400, len(files), 0, 0x200, 0x400, offset,
                       zlib.crc32(data)).ljust(0x200, b"\0")
    head = head[:4] + struct.pack("<I", zlib.crc32(head[8:] + directory)) + head[8:]
    return head + directory + data


class AotaTests(unittest.TestCase):
    def test_lines_cipher_and_lzma(self):
        import lzma
        sdfs = flashimage.build_sdfs({"a.act": dict(index=0, offset=0)}, {"a.act": b"prompt" * 50})
        inner = synthetic_aota({"ota.xml": b"<ota/>", "zephyr.bin": b"ACTHHTCA" + bytes(1000), "sdfs.bin": sdfs})
        chunks = b""
        for i in range(0, len(inner), 0x800):
            packed = lzma.compress(inner[i:i + 0x800])
            chunks += b"LZMA" + struct.pack("<III", 16, len(packed), len(inner[i:i + 0x800])) + packed
        temp = (b"ACTHHTCA" + bytes(0x200 - 8) + chunks).ljust(-(-(0x200 + len(chunks)) // 32) * 32 + 64, b"\0")
        codec = flashimage.Codec(bytes(0x40) + random.Random(3).randbytes(32))
        cipher = b"".join(codec.encrypt(temp[i:i + 32]) for i in range(0, len(temp), 32))
        outer = synthetic_aota({"ota.xml": b"<ota/>", "TEMP.bin": cipher, "param.bin": bytes(512)})
        lines = b"".join(outer[i:i + 32] + b"\xab\xcd" for i in range(0, len(outer), 32))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = aota.decode(lines, out)
            self.assertTrue(manifest["stored_as_34_byte_lines"])
            temp_item = manifest["members"][1]["flash_cipher"]
            self.assertEqual(temp_item["inner_bytes"], len(inner))
            self.assertEqual((out / "TEMP.bin.d" / "inner" / "zephyr.bin").read_bytes(), b"ACTHHTCA" + bytes(1000))
            self.assertEqual((out / "TEMP.bin.d" / "inner" / "sdfs.bin.d" / "a.act").read_bytes(), b"prompt" * 50)


@unittest.skipUnless(os.environ.get("ATSTOOL_FW"), "set ATSTOOL_FW to a vendor .fw package")
class RealPackageTests(unittest.TestCase):
    def test_unchanged_roundtrip(self):
        raw = Path(os.environ["ATSTOOL_FW"]).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            manifest = package.decode(raw, out)
            self.assertEqual(package.repack(out)[0], raw)
            modules = [f for f in manifest["files"] if f.get("encoding") == "module"]
            if modules:
                path = out / "files" / modules[0]["path"]
                path.write_bytes(path.read_bytes() + b"\0")
                data, report = package.repack(out)
                self.assertTrue(report.get("manifest_reencrypted") or "manifest" not in manifest)
                package.decode(data, Path(tmp) / "e")
                self.assertEqual((Path(tmp) / "e" / "files" / modules[0]["path"]).read_bytes(), path.read_bytes())


@unittest.skipUnless(os.environ.get("ATSTOOL_FLASH"), "set ATSTOOL_FLASH to a flash dump")
class RealFlashTests(unittest.TestCase):
    def test_unchanged_roundtrip(self):
        raw = Path(os.environ["ATSTOOL_FLASH"]).read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            flashimage.decode(raw, out)
            self.assertEqual(flashimage.repack(out)[0], raw)
            flash = flashimage.Flash(raw)
            check_compact_sdfs(self, flash.entries, flash.files())


class ActTests(unittest.TestCase):
    def test_encode_decode(self):
        try:
            import numpy as np
        except ModuleNotFoundError:
            self.skipTest("numpy not installed")
        act = runpy.run_path(str(Path(__file__).resolve().parents[1] / "act-tools" / "act.py"))
        t = np.arange(8000) / 16000
        pcm = 0.2 * np.sin(2 * np.pi * 440 * t)
        data = act["encode"](pcm)
        self.assertEqual(data[:2], b"\xe1\xd3")
        self.assertEqual((len(data) - 2) % 20, 0)
        decoded = act["decode"](data)
        self.assertEqual(len(decoded), 8000)
        self.assertGreater(np.corrcoef(pcm[400:], decoded[400:])[0, 1], 0.8)


if __name__ == "__main__":
    unittest.main()
