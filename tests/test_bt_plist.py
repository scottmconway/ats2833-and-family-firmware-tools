import json
import struct
import unittest
import zlib

from atstool.bt_plist import inspect


def snapshot(start, sequence, value, *, corrupt=False, device_mac=None):
    name = b"VM_BT_PLIST1\0"
    header = struct.pack("<IHHHH", 0x1234, 84, 0x42, len(name), len(value))
    record = (header + name + value).ljust(84, b"\0")
    if device_mac is not None:
        name = b"BT_MAC\0"
        size = (12 + len(name) + len(device_mac) + 3) & ~3
        mac_record = struct.pack("<IHHHH", 0x42, size, 0, len(name), len(device_mac))
        record += (mac_record + name + device_mac).ljust(size, b"\0")
    body = record.ljust(0x100 - 24, b"\0")
    body += struct.pack("<4sIIII", b"NVRG", sequence, start, 0x100, len(record))
    return body + struct.pack("<I", zlib.crc32(body) ^ int(corrupt))


class PairingListTests(unittest.TestCase):
    def test_selects_newest_valid_snapshot_and_redacts_link_key(self):
        dummy = b"TEST-LINK-KEY-12"
        value = bytes(0x24) + dummy + bytes(4)
        area = (snapshot(0, 3, bytes(56)) + snapshot(0x100, 5, bytes(56), corrupt=True)
                + snapshot(0x200, 4, value)).ljust(0x10000, b"\xff")
        report = inspect(area)
        self.assertEqual(report["crc_invalid_trailer_offsets"], ["0x1e8"])
        latest, = report["snapshots_newest_first"]
        row, = latest["items"]
        self.assertEqual(latest["sequence"], "0x4")
        self.assertTrue(row["populated"])
        self.assertEqual(row["link_key_field"]["offset"], {"nvram": "0x23d"})
        self.assertTrue(row["link_key_field"]["nonzero"])
        self.assertEqual(row["link_key_field"]["contents"], "redacted")
        for result in (report, inspect(area, history=True)):
            serialized = json.dumps(result)
            self.assertNotIn(dummy.decode(), serialized)
            self.assertNotIn(dummy.hex(), serialized.lower())

    def test_flash_offsets_and_history_across_sequence_wrap(self):
        area = (snapshot(0, 0xFFFFFFFF, bytes(56)) + snapshot(0x100, 0, bytes(56)))
        flash = bytes(0x70000) + area.ljust(0x10000, b"\xff")
        latest, older = inspect(flash, history=True)["snapshots_newest_first"]
        self.assertEqual((latest["sequence"], older["sequence"]), ("0x0", "0xffffffff"))
        row, = latest["items"]
        self.assertEqual(row["record_offset"], {"nvram": "0x100", "flash": "0x70100"})
        self.assertFalse(row["link_key_field"]["nonzero"])
        self.assertIsNone(row["peer_name"])
        self.assertIsNone(row["peer_mac"])

    def test_rejects_input_without_valid_snapshots(self):
        with self.assertRaisesRegex(ValueError, "no CRC-valid"):
            inspect(snapshot(0, 7, bytes(56), corrupt=True).ljust(0x10000, b"\xff"))

    def test_reads_peer_address_and_name_from_both_input_formats(self):
        field = "Café Phone".encode().ljust(30, b"\0")
        value = bytes.fromhex("00 01 23 45 67 AB") + field + b"X" * 20
        area = snapshot(0, 7, value).ljust(0x10000, b"\xff")
        for raw in (area, bytes(0x70000) + area):
            row, = inspect(raw)["snapshots_newest_first"][0]["items"]
            self.assertEqual(row["peer_mac"], "AB:67:45:23:01:00")
            self.assertEqual(row["peer_name"], "Café Phone")

    def test_does_not_report_malformed_peer_name_fields(self):
        for field in (b"\xff\0", b"Phone\0garbage", b"Phone\n\0", b"A" * 30):
            with self.subTest(field=field):
                value = bytes(6) + field.ljust(30, b"\0") + b"X" * 20
                area = snapshot(0, 7, value).ljust(0x10000, b"\xff")
                row, = inspect(area)["snapshots_newest_first"][0]["items"]
                self.assertIsNone(row["peer_name"])

    def test_device_mac_uses_ascii_order_and_belongs_to_its_snapshot(self):
        area = (snapshot(0, 7, bytes(56)) +
                snapshot(0x100, 8, bytes(56), device_mac=b"001122aabbcc")).ljust(0x10000, b"\xff")
        for raw in (area, bytes(0x70000) + area):
            latest, older = inspect(raw, history=True)["snapshots_newest_first"]
            self.assertEqual(latest["device_mac"], "00:11:22:AA:BB:CC")
            self.assertIsNone(older["device_mac"])
            self.assertIsNone(latest["items"][0]["peer_mac"])

    def test_rejects_malformed_device_mac(self):
        area = snapshot(0, 7, bytes(56), device_mac=b"not an addr!").ljust(0x10000, b"\xff")
        with self.assertRaisesRegex(ValueError, "invalid or duplicate BT_MAC"):
            inspect(area)
