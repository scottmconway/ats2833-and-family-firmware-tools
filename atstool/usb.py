"""USB access to ATS283x speakers in ADFU (firmware-update) mode, through Actions' flash helper.

ADFU speaks USB mass-storage bulk-only transport framing with vendor command blocks (0xCD + subcode). The mask
ROM only offers RAM access (CD/13 write, CD/93 read, CD/20 execute); flash access needs a helper program in RAM.
We upload Actions' C-SKY ADFU-server helper (e.g. mp_usb_andes.bin, which the user extracts from a vendor update
package; its manifest's ADFUS row gives the load address, 0x69000) to RAM, read it back, execute it, and then use
its sector commands:

  0x16 init   0x15 storage info (512 bytes; JEDEC ID at 4..7, log2 capacity at 6)   0x14 echo storage info
  0x90 read sectors   0x17 erase sectors   0x10 write sectors   0x30 CRC-32 verify (address, length, crc)

Every command is checked for a clean status; on any error stop, power-cycle the speaker and start again.
"""

import io
import struct
import time
import zlib
from contextlib import ExitStack, contextmanager

from . import factory
from .crypto import require
from .flashimage import ERASE_BLOCK, KEY_SLICE, Flash, sha256

VID = PID = 0x10D6
HELPER_ADDRESS = 0x69000
KNOWN_HELPERS = {
    "7bedab97f1f5fee283fadf8896ed5a5c834118da5428f2d945988c436334df1f":
        "mp_usb_andes.bin from EarFun UBoom L 1.2.7 (tested, load address 0x69000)",
}
MIPS_KSEG = 0x80000000  # ATS282x (MIPS) helpers load at 0xBFCxxxxx; they cannot run on the C-SKY ATS283x
UPLOAD_CHUNK, READBACK_CHUNK = 4096, 512
SECTOR = 512
READ_SECTORS = 128
TESTED_JEDEC = {"c8401500": "GigaDevice GD25Q16 (2 MiB)"}
DISCARD_SECTOR = 0xFF000000
TIMEOUT_MS = 10000

ROM = {0x13: "RAM write", 0x93: "RAM read", 0x20: "execute"}
HELPER_READ = {0x16: "init", 0x15: "storage info", 0x14: "storage info echo", 0x90: "read sectors"}
HELPER_WRITE = {**HELPER_READ, 0x17: "erase sectors", 0x10: "write sectors", 0x30: "CRC-32 verify"}


class Link:
    def __init__(self, device, endpoint_out, endpoint_in, timeout=TIMEOUT_MS):
        self.device, self.out, self.inp, self.timeout = device, endpoint_out, endpoint_in, timeout
        self.buffer = bytearray()

    def write(self, data):
        count = self.device.write(self.out, data, timeout=self.timeout)
        require(count == len(data), f"short USB write {count}/{len(data)}")

    def read(self, length, reject_status=False):
        while len(self.buffer) < length:
            data = bytes(self.device.read(self.inp, 16384, timeout=self.timeout))
            require(data, "empty USB response")
            self.buffer.extend(data)
            if reject_status and len(self.buffer) == 13 and self.buffer[:4] == b"USBS":
                raise ValueError(f"device returned a status instead of {length} data bytes")
        result = bytes(self.buffer[:length])
        del self.buffer[:length]
        return result

    def command(self, subcode, allowed, *, length=0, address=0, data_in=0, data_out=None):
        """One CBW (0xCD, subcode, length, address) + optional data phase + CSW, which must report success."""
        require(subcode in allowed, f"command {subcode:#04x} is not allowed here")
        name = allowed[subcode]
        transfer = data_in or (len(data_out) if data_out else 0)
        cb = b"\xcd" + struct.pack("<B3xII4x", subcode, length, address)[:15]
        try:
            self.write(struct.pack("<4sIIBBB16s", b"USBC", 0, transfer, 0x80 if data_in else 0, 0, 16, cb))
            if data_out:
                self.write(data_out)
            reply = self.read(data_in, reject_status=True) if data_in else b""
            signature, _, residue, status = struct.unpack("<4sIIB", self.read(13))
            require(signature == b"USBS", "status without USBS signature")
            require(status == 0, f"status={status}, residue={residue}")
            require(not self.buffer, "unexpected trailing bytes")
        except (ValueError, OSError) as error:
            raise RuntimeError(f"{name} ({subcode:#04x}) failed: {error}. "
                               "Stop, power-cycle the speaker back into update mode and start again.") from error
        return reply


def find_device(bus=None, address=None):
    try:
        import usb.core
    except ModuleNotFoundError as error:
        raise RuntimeError("USB commands need PyUSB (pip install pyusb) and libusb-1.0") from error
    try:
        devices = list(usb.core.find(find_all=True, idVendor=VID, idProduct=PID))
    except usb.core.NoBackendError as error:
        raise RuntimeError("PyUSB found no backend; install libusb-1.0") from error
    if bus is not None:
        devices = [d for d in devices if d.bus == bus and (address is None or d.address == address)]
    require(devices, f"no {VID:04x}:{PID:04x} (Actions ADFU) device found; is the speaker in update mode?")
    require(len(devices) == 1, "several ADFU devices found; pick one with --bus/--address: "
            + ", ".join(f"{d.bus}/{d.address}" for d in devices))
    return devices[0]


@contextmanager
def open_link(device, detach_kernel_driver=False):
    import usb.util
    with ExitStack() as stack:
        stack.callback(usb.util.dispose_resources, device)
        candidates = []
        for interface in device.get_active_configuration():
            if interface.bAlternateSetting or interface.bInterfaceClass not in (8, 255):
                continue
            bulk = [ep.bEndpointAddress for ep in interface if ep.bmAttributes & 3 == 2]
            inputs, outputs = [a for a in bulk if a & 0x80], [a for a in bulk if not a & 0x80]
            if len(inputs) == len(outputs) == 1:
                candidates.append((interface.bInterfaceNumber, outputs[0], inputs[0]))
        require(len(candidates) == 1, "expected exactly one bulk IN/OUT interface on the ADFU device")
        number, endpoint_out, endpoint_in = candidates[0]
        if device.is_kernel_driver_active(number):
            require(detach_kernel_driver, "a kernel driver owns the ADFU interface; rerun with --detach-kernel-driver")
            device.detach_kernel_driver(number)
            stack.callback(device.attach_kernel_driver, number)
        usb.util.claim_interface(device, number)
        stack.callback(usb.util.release_interface, device, number)
        yield Link(device, endpoint_out, endpoint_in)


def check_helper(helper, address):
    """Refuse helpers that cannot be right; return a warning (or None) for ones that merely are not tested."""
    require(helper, "helper file is empty")
    require(address < MIPS_KSEG, f"helper address {address:#x} is a MIPS (ATS282x) address; atstool only drives "
                                 "C-SKY ATS283x helpers (e.g. mp_usb_andes.bin at 0x69000)")
    if sha256(helper) not in KNOWN_HELPERS:
        return (f"helper SHA-256 {sha256(helper)[:16]}... is not one atstool was tested with; "
                f"make sure it is a C-SKY ADFUS helper and {address:#x} is its ADFUS load address")
    return None


def start_helper(link, helper, address=HELPER_ADDRESS):
    """Upload the helper to RAM, verify it by reading it back, execute it, then init and query the flash."""
    check_helper(helper, address)
    link.command(0x93, ROM, length=16, address=address, data_in=16)  # known-good control read first
    for offset in range(0, len(helper), UPLOAD_CHUNK):
        part = helper[offset:offset + UPLOAD_CHUNK]
        link.command(0x13, ROM, length=len(part), address=address + offset, data_out=part)
    readback = io.BytesIO()
    for offset in range(0, len(helper), READBACK_CHUNK):
        size = min(READBACK_CHUNK, len(helper) - offset)
        readback.write(link.command(0x93, ROM, length=size, address=address + offset, data_in=size))
    require(readback.getvalue() == helper, "helper readback differs from the upload; not executing it")
    link.command(0x20, ROM, address=address)
    time.sleep(0.1)
    link.command(0x16, HELPER_READ)
    info = link.command(0x15, HELPER_READ, length=SECTOR, data_in=SECTOR)
    jedec = info[4:8].hex()
    capacity = 1 << info[6] if 0x13 <= info[6] <= 0x19 else None
    return info, dict(jedec_id=jedec, flash_part=TESTED_JEDEC.get(jedec, "untested"), capacity_bytes=capacity)


def read_flash(link, info, size):
    require(size % (SECTOR * READ_SECTORS) == 0, "flash size must be a multiple of 64 KiB")
    link.command(0x14, HELPER_READ, data_out=info)
    image = bytearray()
    for lba in range(0, size // SECTOR, READ_SECTORS):
        image += link.command(0x90, HELPER_READ, length=READ_SECTORS, address=lba, data_in=READ_SECTORS * SECTOR)
    return bytes(image)


def read_flash_twice(link, info, size):
    first, second = read_flash(link, info, size), read_flash(link, info, size)
    require(first == second, "two consecutive full reads differ; the dump is not trustworthy")
    return first


# ---- write planning (offline, testable) ----

def plan_write(current, new, allow_factory=False):
    """Which 64 KiB blocks to rewrite to turn CURRENT (just read from the chip) into NEW.

    Allowed: blocks spanned by sdfs (from the current and the new image), and, with ALLOW_FACTORY, the factory
    properties block. NVRAM is ignored (it changes at run time; the chip's copy is kept). Anything else refuses.
    Returns (target image, ascending block list, notes)."""
    require(len(new) == len(current), f"image is {len(new)} bytes; the chip holds {len(current)}")
    require(new[KEY_SLICE] == current[KEY_SLICE],
            "image comes from a different device (cipher key at 0x40 differs); refusing")
    old_flash, new_flash = Flash(current), Flash(new)
    require(new_flash.sdfs_base == old_flash.sdfs_base, "sdfs base differs from the chip's")
    writable = set(old_flash.sdfs_blocks()) | set(new_flash.sdfs_blocks())
    require(max(writable) < old_flash.factory_base, "sdfs would reach the factory/NVRAM blocks")
    target, notes = bytearray(current), []
    blocks = []
    for block in range(0, len(current), ERASE_BLOCK):
        before, after = current[block:block + ERASE_BLOCK], new[block:block + ERASE_BLOCK]
        if before == after:
            continue
        if block == old_flash.nvram_base:
            notes.append(f"NVRAM block {block:#08x} differs; keeping the chip's copy")
            continue
        if block == old_flash.factory_base:
            require(allow_factory, f"factory-properties block {block:#08x} differs; pass --allow-factory-write")
            factory.parse(new)
        else:
            require(block in writable, f"block {block:#08x} differs but lies outside sdfs "
                                       "(boot, firmware and other regions are never written)")
        target[block:block + ERASE_BLOCK] = after
        blocks.append(block)
    target = bytes(target)
    if blocks:
        Flash(target)
    return target, blocks, notes


def rewrite_block(link, info, block, before, after):
    """Read-compare, erase, write, CRC-verify and read back one 64 KiB block. No reset is sent."""
    count, lba = ERASE_BLOCK // SECTOR, block // SECTOR
    link.command(0x14, HELPER_WRITE, data_out=info)
    current = link.command(0x90, HELPER_WRITE, length=count, address=lba, data_in=ERASE_BLOCK)
    if current == after:
        return dict(block=f"{block:#08x}", written=False, note="already up to date")
    require(current == before, f"block {block:#08x} changed since it was read; nothing erased")
    link.command(0x17, HELPER_WRITE, length=count, address=lba)
    link.command(0x10, HELPER_WRITE, length=count, address=lba, data_out=after)
    link.command(0x30, HELPER_WRITE, length=12, data_out=struct.pack("<III", block, len(after), zlib.crc32(after)))
    readback = link.command(0x90, HELPER_WRITE, length=count, address=lba, data_in=ERASE_BLOCK)
    require(readback == after, f"read-back of block {block:#08x} differs; keep the speaker in update mode, "
                               "restore from the backup")
    # The vendor tool ends each write with a write to an out-of-range sector, which flushes the helper.
    link.command(0x10, HELPER_WRITE, length=1, address=DISCARD_SECTOR, data_out=bytes(SECTOR))
    return dict(block=f"{block:#08x}", written=True, crc_verified=True, readback_matches=True)


def write_blocks(link, info, current, target, blocks):
    """Highest address first, so the sdfs header block is rewritten last."""
    return [rewrite_block(link, info, b, current[b:b + ERASE_BLOCK], target[b:b + ERASE_BLOCK])
            for b in sorted(blocks, reverse=True)]
