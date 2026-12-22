#!/usr/bin/env python3
"""Produce an annotated C-SKY V2 (CK802) listing of the ADFUS helper.

Requires a csky-capable GNU objdump (see helper/README.md).  The raw image is
wrapped in a minimal ELF so that objdump picks the CK802/ABIv2 decoder (in raw
"binary" mode it falls back to C-SKY V1) and so that function names and $t/$d
mapping symbols can separate code from data.
"""
import argparse
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

BASE = 0x69000
TEXT_END = 0x6ACE8          # first byte of .rodata
EFLAGS_CK802 = 0x20000010 | (2 << 24)   # ABIv2 | ARCH_802 | VERSION_V2

# Entry points not discoverable by following calls.
ROOTS = {0x69000: "_vector_reset", 0x69008: "_exception_entry"}

# Pointer tables in .rodata: (address, entry count, comment).
PTR_TABLES = [
    (0x6B174, 34, "spinor0 ioctl switch table (index = ioctl cmd)"),
    (0x6B238, 6, "spinor0 driver api: init, read, write, ioctl, erase, flush"),
    (0x6B294, 34, "spinor1 ioctl switch table (index = ioctl cmd)"),
    (0x6B358, 6, "spinor1 driver api: init, read, write, ioctl, erase, flush"),
]

# (name, note) for addresses identified by reading the code.  Others get sub_/loc_.
SYMBOLS = {
    0x69000: ("_vector_reset", "Entry from ROM 'execute 0x69000': bsr _start."),
    0x69008: ("_exception_entry", "Common exception/IRQ trap: save r0-r15, epsr, epc; jump to exception_handler."),
    0x69040: ("_start", "Zero .bss 0x6c140-0x6d620, copy .data 0x6b400->0x6c000, call main; spin if it returns."),
    0x6908C: ("main", "hardware_init, usb_init(usb_cbw_callback), then service USB until a reset/exit\n"
                      "request (state+0) or deferred call (state+3/+4, CBW 0x20); finally reset/reboot."),
    0x691B8: ("read_sectors", "read_sectors(dev, lba, count): dev->api->read into 0x60000 in 32-sector (16 KiB)\n"
                              "chunks and usb_bulk_send each chunk."),
    0x692A4: ("write_sectors", "write_sectors(dev, lba, count): usb_bulk_recv 16 KiB chunks into 0x60000, then\n"
                               "dev->api->write; logs transfer/write timings."),
    0x69464: ("cmd_rw_sectors", "CBW 0x10 (write) / 0x90 (read).  Bit 7 of the subcode selects direction.\n"
                                "CB[2]=device, length=sector count, address=LBA.  If address[31:24]==0xFF the\n"
                                "transfer goes to a null device: reads return zero-filled 512-byte sectors and\n"
                                "writes are drained and discarded (this is atstool's DISCARD_SECTOR 0xFF000000)."),
    0x69520: ("cmd_verify_crc32", "CBW 0x30: receive {start, length, crc32}; read flash in 16 KiB chunks, CRC-32 it\n"
                                  "and set status 0xFF (CSW failure) on mismatch."),
    0x6968C: ("adfus_dispatch", "Handle CB[0]==0xCD: case = (CB[1] - 0x10) & 0x7F via jump table 0x69904\n"
                                "(51 entries), so 0x10/0x90, 0x13/0x93 ... share handlers; bit 7 = device-to-host."),
    0x696AA: ("case_17_erase", "CBW 0x17 (and 0x42): dev->api->erase(lba*512, sectors*512)."),
    0x69706: ("case_18_set_reset", "CBW 0x18: store CB[5], CB[2], CB[3] as reset parameters (printed by main)."),
    0x69736: ("case_20_deferred_call", "CBW 0x20: remember address; main calls it after the CSW is sent."),
    0x69742: ("case_21_call", "CBW 0x21: call address(&state+0xc) now; negative return = failure."),
    0x69754: ("case_23_get_status", "CBW 0x23: send state+0xc buffer (at most state+0x10 bytes)."),
    0x69768: ("case_30_verify", "CBW 0x30 -> cmd_verify_crc32."),
    0x6976E: ("case_13_memory", "CBW 0x13 / 0x93: raw RAM write / read of <length> bytes at <address>."),
    0x69780: ("case_14_set_info", "CBW 0x14: receive 512 bytes, dev->api->ioctl(dev, 1, buf) (set storage info)."),
    0x697A0: ("case_15_get_info", "CBW 0x15: dev->api->ioctl(dev, 0, buf), log chip ID, send 512 bytes."),
    0x697E4: ("case_16_init", "CBW 0x16: select device CB[2] (0=spinor0, else spinor1), api->init(dev, CB[4])."),
    0x69814: ("case_41_get_chipid", "CBW 0x41: dev->api->ioctl(dev, 16, buf), send 4-byte flash ID."),
    0x6989A: ("case_10_rw_sectors", "CBW 0x10 / 0x90 -> cmd_rw_sectors."),
    0x698A0: ("case_unsupported", "Any other subcode: log 'NOT SUPPORT' and fail the CSW."),
    0x699D0: ("usb_cbw_callback", "Read the 31-byte CBW into 0x6c160 and check 'USBC'.  CB[0]: 0xCD -> adfus_dispatch;\n"
                                  "0xB0 -> send CSW and set state+1 (leave helper); 0xCC -> ignored."),
    0x69CFC: ("irq_attach", "Install handler in the IRQ vector table at 0x6c080 (slot 11 = USB)."),
    0x69D08: ("irq_init", "Mask/clear interrupt controller at 0xe000e100; fill vector table 0x6c000 with\n"
                          "_exception_entry; VBR=0x6c000; PSR=0x80000140."),
    0x69D88: ("hardware_init", "Clocks, PMU, UART (3 Mbaud at 0xc0090010), interrupt controller."),
    0x69E40: ("usb_isr", "USB interrupt (IRQ 11): call the CBW callback when a bulk-OUT packet arrives."),
    0x69EDC: ("usb_read_fifo", "usb_read_fifo(buf, len): copy len bytes from the EP OUT FIFO."),
    0x69F18: ("usb_send_csw", "Write the 13-byte CSW at 0x6c180 to the EP IN FIFO and wait."),
    0x69F8C: ("usb_bulk_recv", "usb_bulk_recv(buf, len): DMA (0xc0040100) from bulk OUT."),
    0x6A09C: ("usb_bulk_send", "usb_bulk_send(buf, len): DMA (0xc0040100) to bulk IN."),
    0x6A210: ("usb_init", "usb_init(callback): configure endpoints, save callback at 0x6c144, attach usb_isr."),
    0x6A29C: ("usb_stop", "Disable USB endpoints/interrupts."),
    0x6A2D4: ("usb_is_active", "Feed watchdog; return 1 while the USB link is up."),
    0x6A2F0: ("spinor0_get", "Return the spinor0 device (if arg == 0)."),
    0x6A300: ("spinor1_get", "Return the spinor1 device (if arg == 0)."),
    0x6A310: ("crc32_update", "crc32_update(buf, len, crc): reflected CRC-32 (zlib) using crc32_table."),
    0x6A344: ("rom_memset", "ROM API table at 0x290: +0x04 memset."),
    0x6A350: ("rom_memcpy", "ROM API +0x08 memcpy."),
    0x6A35C: ("rom_vsnprintf", "ROM API +0x0c vsnprintf."),
    0x6A370: ("rom_uart_init", "ROM API +0x10 uart_init(base, baud)."),
    0x6A37C: ("rom_uart_write", "ROM API +0x14 uart_write(buf, len)."),
    0x6A388: ("rom_udelay", "ROM API +0x64 udelay(us)."),
    0x6A394: ("rom_time_us", "ROM API +0x58 microsecond timer."),
    0x6A3A0: ("rom_api_d0", "ROM API +0xd0 (returns a value used by spinor setup)."),
    0x6A3AC: ("rom_api_d8", "ROM API +0xd8 (returns a value used by spinor setup)."),
    0x6A3B8: ("rom_irq_enable", "ROM API +0xbc irq_enable(irq)."),
    0x6A3C8: ("time_us", None),
    0x6A3D0: ("udelay", None),
    0x6A3FC: ("system_reset", "Reboot via PMU/watchdog; never returns."),
    0x6A444: ("printk", "printk(fmt, ...): rom_vsnprintf into a 100-byte stack buffer, rom_uart_write."),
    0x6A4A4: ("wdt_feed", None),
    0x6A4B4: ("wdt_start", None),
    0x6A4C8: ("wdt_disable", None),
    0x6A4D4: ("exception_handler", "Print 'CPU Exception', r0-r15, epsr, epc to the UART, then hang."),
    0x6A55C: ("spinor0_ioctl", "ioctl 0 get info (512 B), 1 set info, 16 JEDEC ID (4 B), 32 set/clear flag,\n33 ready = !(RDSR & WIP)."),
    0x6A5D4: ("spinor_hw_init", "SPI controller and pinmux ('mfp %d') setup."),
    0x6A858: ("spinor0_init", "Init controller, read JEDEC ID into 0x6c1e0, log 'nor id'."),
    0x6A8A8: ("spinor0_device", None),
    0x6A8DC: ("spinor1_ioctl", "Same cases as spinor0_ioctl."),
    0x6A954: ("spinor1_init", None),
    0x6A9C0: ("spinor1_device", None),
    0x6A9F4: ("spinor_erase_4k", "Erase one 4 KiB sector ('#e4')."),
    0x6AAB0: ("spinor_read", None),
    0x6AABC: ("spinor_write", None),
    0x6AAC8: ("spinor_erase", "Erase a byte range: 64 KiB blocks when aligned ('#e64'), else 4 KiB sectors."),
    0x6AC14: ("spinor_flush", "Returns 0."),
    0x6AC18: ("__udivsi3", None),
    0x6AC64: ("__modsi3", None),
    0x6ACB8: ("__umodsi3", None),
    0x6AD3C: ("crc32_table", "256-entry CRC-32 table (polynomial 0xEDB88320)."),
}
NAMES = {a: n for a, (n, _) in SYMBOLS.items()}
NOTES = {a: n for a, (_, n) in SYMBOLS.items() if n}

TERMINATORS = {"rts", "jmp", "br", "rte", "nir", "jmpi", "bkpt"}
BRANCHES = {"br", "bt", "bf", "bez", "bnez", "bhz", "blsz", "bhsz", "bnezad"}
LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f]+)\s*\t(\S+)\s*\t?(.*)$")


def build_elf(image: bytes, symbols) -> bytes:
    """ELF32 LE, EM_CSKY, one .text section at BASE plus a symbol table."""
    strtab = bytearray(b"\0")
    syms = [b"\0" * 16]
    for addr, name, kind in sorted(symbols):
        off = len(strtab)
        strtab += name.encode() + b"\0"
        info = (0 << 4) | (2 if kind == "func" else 0)  # STB_LOCAL
        syms.append(struct.pack("<IIIBBH", off, addr, 0, info, 0, 1))
    symtab = b"".join(syms)
    shstr = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    names = {n: shstr.index(n.encode()) for n in (".text", ".symtab", ".strtab", ".shstrtab")}
    off = 52
    text_off = off
    off += len(image)
    off = (off + 3) & ~3
    sym_off = off
    off += len(symtab)
    str_off = off
    off += len(strtab)
    shs_off = off
    off += len(shstr)
    off = (off + 3) & ~3
    sh_off = off
    ehdr = struct.pack(
        "<4sBBBB8xHHIIIIIHHHHHH",
        b"\x7fELF", 1, 1, 1, 0, 2, 39, 1, BASE, 0, sh_off, EFLAGS_CK802,
        52, 0, 0, 40, 5, 4,
    )
    sh = [b"\0" * 40]
    sh.append(struct.pack("<10I", names[".text"], 1, 6, BASE, text_off, len(image), 0, 0, 2, 0))
    sh.append(struct.pack("<10I", names[".symtab"], 2, 0, 0, sym_off, len(symtab), 3, len(syms), 4, 16))
    sh.append(struct.pack("<10I", names[".strtab"], 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0))
    sh.append(struct.pack("<10I", names[".shstrtab"], 3, 0, 0, shs_off, len(shstr), 0, 0, 1, 0))
    out = bytearray(ehdr + image)
    out += b"\0" * (sym_off - len(out)) + symtab + strtab + shstr
    out += b"\0" * (sh_off - len(out))
    return bytes(out + b"".join(sh))


def objdump(objdump_bin, elf: bytes, start=None, stop=None):
    with tempfile.NamedTemporaryFile(suffix=".elf") as f:
        f.write(elf)
        f.flush()
        cmd = [objdump_bin, "-d", "-z", "-w", f.name]
        if start is not None:
            cmd += [f"--start-address={start:#x}", f"--stop-address={stop:#x}"]
        return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def parse(text):
    out = {}
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            out[addr] = (len(m.group(2)) // 2, m.group(3), m.group(4).strip())
    return out


class Decoder:
    def __init__(self, objdump_bin, image):
        self.objdump_bin = objdump_bin
        self.elf = build_elf(image, [])
        self.cache = parse(objdump(objdump_bin, self.elf))

    def __call__(self, addr):
        if addr not in self.cache:
            self.cache.update(parse(objdump(self.objdump_bin, self.elf, addr, min(addr + 64, BASE + 0x2540))))
        return self.cache[addr]


def hex_targets(ops):
    return [int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", ops.split("//")[0])]


def word(image, addr):
    return struct.unpack_from("<I", image, addr - BASE)[0]


def switch_bound(history):
    """Case count from the bounds check preceding a jump-table dispatch."""
    for i in range(len(history) - 1, -1, -1):
        mn, ops = history[i]
        if mn == "cmphsi":
            return int(ops.split(",")[-1])
        if mn == "cmphs":
            reg = ops.split(",")[-1].strip()
            for mn2, ops2 in reversed(history[:i]):
                if mn2 == "movi" and ops2.split(",")[0].strip() == reg:
                    return int(ops2.split(",")[-1])
    return None


def explore(decode, image):
    code, funcs, pools, jump_targets = set(), dict(ROOTS), {}, set()
    data = set()
    work = list(ROOTS)
    for tab, n, _ in PTR_TABLES:
        for i in range(n):
            t = word(image, tab + 4 * i)
            work.append(t)
            jump_targets.add(t)
    while work:
        pc = work.pop()
        history = []
        while BASE <= pc < TEXT_END and pc not in code and pc not in data:
            size, mn, ops = decode(pc)
            code.update(range(pc, pc + size))
            nxt = pc + size
            if mn in ("lrw", "jmpi", "jsri") and "//" in ops:
                pool = int(ops.split("//")[1].split()[0], 16)
                v = pools[pool] = word(image, pool)
                data.update(range(pool, pool + 4))
                ahead, q = [], nxt
                for _ in range(4):
                    s2, m2, _o = decode(q)
                    ahead.append(m2)
                    q += s2
                if mn == "lrw" and BASE <= v < TEXT_END and "jmp" in ahead and "ld.w" in ahead:
                    n = switch_bound(history)
                    entries = []
                    while (n is None or len(entries) < n) and BASE <= word(image, v + 4 * len(entries)) < TEXT_END:
                        entries.append(word(image, v + 4 * len(entries)))
                    data.update(range(v, v + 4 * len(entries)))
                    work += entries
                    jump_targets.update(entries)
                # Function pointers (callbacks, ISR hooks) are loaded with lrw.
                elif mn == "lrw" and BASE <= v < TEXT_END and not v & 1 and not c_string(image, v):
                    funcs.setdefault(v, None)
                    work.append(v)
                if mn in ("jmpi", "jsri"):
                    work.append(v)
                    if mn == "jsri":
                        funcs.setdefault(v, None)
            elif mn == "bsr":
                t = hex_targets(ops)[0]
                funcs.setdefault(t, None)
                work.append(t)
            elif mn in BRANCHES:
                work.append(hex_targets(ops)[-1])
            if mn in TERMINATORS or mn == "pop":
                break
            history.append((mn, ops))
            pc = nxt
    return code - data, funcs, pools, jump_targets


def c_string(image, addr):
    i = addr - BASE
    end = image.find(b"\0", i)
    s = image[i:end]
    if end < 0 or len(s) < 1 or any(c < 0x20 and c not in (9, 10, 13) or c > 0x7E for c in s):
        return None
    return s.decode()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("-o", "--output", type=Path)
    ap.add_argument("--objdump", default="csky-elf-objdump")
    a = ap.parse_args()
    image = a.image.read_bytes()
    decode = Decoder(a.objdump, image)
    code, funcs, pools, jump_targets = explore(decode, image)

    names = {}
    for f in funcs:
        names[f] = NAMES.get(f) or f"sub_{f:05x}"
    for t in jump_targets - set(funcs):
        names[t] = NAMES.get(t) or f"loc_{t:05x}"
    names.update({k: v for k, v in NAMES.items() if k not in names})

    # Mapping symbols: $t where code starts, $d where data starts.
    syms = []
    prev = None
    for addr in range(BASE, BASE + len(image), 2):
        cur = addr in code
        if cur != prev:
            syms.append((addr, "$t" if cur else "$d", "map"))
            prev = cur
    for addr, name in names.items():
        syms.append((addr, name, "func" if addr in code else "obj"))
    listing = objdump(a.objdump, build_elf(image, syms))

    strings = {v: c_string(image, v) for v in pools.values() if BASE <= v < BASE + len(image)}
    strings = {k: s for k, s in strings.items() if s}
    tables = {t: c for t, _, c in PTR_TABLES}

    def describe(v):
        if v in strings:
            return '"' + strings[v].encode("unicode_escape").decode() + '"'
        if v in names:
            return names[v]
        return None

    out = [
        "/*",
        " * mp_usb_andes.bin - ADFUS flash-server helper, annotated disassembly.",
        " * ISA: C-SKY V2 (CK802, ABIv2), little-endian.  Load/entry address 0x69000.",
        " * Generated by scripts/disasm_helper.py; this is a listing, not reassemblable source.",
        " *",
        " *   0x69000-0x6ace7  .text (literal pools and some strings inline)",
        f" *   0x6ace8-0x6b3ff  .rodata (strings, CRC32 table, SPI-NOR tables)",
        " *   0x6b400-0x6b53f  .data load image (all zero), copied to 0x6c000 by _start",
        " *   0x6c140-0x6d61f  .bss, zeroed by _start; 0x60000 is the 16 KiB transfer buffer",
        " */",
    ]
    skip_until = 0
    for line in listing.splitlines()[6:]:
        m = LINE_RE.match(line)
        if not m:
            hdr = re.match(r"^([0-9a-f]+) <(.+)>:$", line)
            if hdr:
                addr = int(hdr.group(1), 16)
                if addr in tables:
                    out += ["", f"/* {tables[addr]} */"]
                if addr in NOTES:
                    out += ["/*"] + [f" * {n}" for n in NOTES[addr].splitlines()] + [" */"]
            out.append(line)
            continue
        addr = int(m.group(1), 16)
        if addr < skip_until:
            continue
        if addr not in code and addr in strings:
            s = strings[addr]
            ln = len(s.encode()) + 1
            out.append(f"   {addr:x}:\t.asciz\t\"{s.encode('unicode_escape').decode()}\"")
            skip_until = addr + ln
            continue
        mn, ops = m.group(3), m.group(4)
        note = None
        if mn in ("lrw", "jmpi", "jsri") and "//" in ops:
            pool = int(ops.split("//")[1].split()[0], 16)
            note = describe(pools.get(pool, word(image, pool)))
        elif addr not in code and m.group(3).startswith(".long"):
            v = word(image, addr) if addr % 4 == 0 else None
            note = describe(v) if v is not None else None
        if note:
            line += f"\t; {note}"
        out.append(line)
    text = "\n".join(out) + "\n"
    if a.output:
        a.output.write_text(text)
    else:
        sys.stdout.write(text)
    covered = len(code)
    print(f"{len(funcs)} functions, {covered} code bytes, {len(pools)} literals", file=sys.stderr)


if __name__ == "__main__":
    main()
