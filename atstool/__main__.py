"""atstool: dump, decode, repack and write firmware of Actions ATS283x Bluetooth speakers."""

import argparse
import json
import sys
import time
from pathlib import Path

from . import acttest, aota, bt_plist, factory, flashimage, package
from .crypto import require
from .flashimage import sha256
from .usb import HELPER_ADDRESS, KNOWN_HELPERS, MIPS_KSEG, check_helper, plan_write


def emit(value):
    print(json.dumps(value, indent=2))


def write_new(path, data):
    with Path(path).open("xb") as output:
        output.write(data)


def cmd_decode(args):
    raw = args.input.read_bytes()
    if acttest.is_acttest(raw):
        result = acttest.decode(raw, args.output)
        emit(dict(type="ACTTEST0 container", output=str(args.output), checks=result["checks"],
                  members=[{k: m[k] for k in ("name", "size", "crc_ok", "nested_package", "nested_package_error")
                            if k in m} for m in result["members"]]))
    elif aota.is_aota(raw):
        result = aota.decode(raw, args.output)
        emit(dict(type="AOTA image (decode only)", output=str(args.output), checks=result["checks"],
                  members=[m["name"] for m in result["members"]]))
    elif package.is_package(raw):
        result = package.decode(raw, args.output)
        emit(dict(type="fw package", output=str(args.output), files=len(result["files"]),
                  manifest=result.get("manifest", {}).get("values")))
    else:
        result = flashimage.decode(raw, args.output)
        emit(dict(type="flash image", output=str(args.output), sdfs_files=len(result["sdfs"]["files"]),
                  sdfs=dict((k, v) for k, v in result["sdfs"].items() if k != "files"),
                  factory_properties=result.get("factory_properties")))


def cmd_repack(args):
    if (args.directory / package.PACKAGE_MANIFEST).is_file():
        data, report = package.repack(args.directory)
    elif (args.directory / acttest.MANIFEST).is_file():
        data, report = acttest.repack(args.directory)
    elif (args.directory / flashimage.FLASH_MANIFEST).is_file():
        data, report = flashimage.repack(args.directory)
    else:
        raise ValueError(f"{args.directory} has no {package.PACKAGE_MANIFEST}, {acttest.MANIFEST} or "
                         f"{flashimage.FLASH_MANIFEST} (AOTA images are decode-only)")
    write_new(args.output, data)
    emit(dict(report, output=str(args.output), sha256=sha256(data)))


def cmd_factory(args):
    image = args.image.read_bytes()
    if not args.set:
        for _, name, value in factory.parse(image)["records"]:
            print(f"{name}={value.decode('ascii', 'replace')}")
        return
    require(args.output is not None, "--set needs an output path")
    changes = {}
    for item in args.set:
        name, sep, value = item.partition("=")
        require(bool(sep), f"bad --set {item!r}; use NAME=VALUE")
        changes[name] = value.encode("ascii")
    patched = factory.set_values(image, changes)
    write_new(args.output, patched)
    emit(dict(output=str(args.output), sha256=sha256(patched), changed=dict(item.split("=", 1) for item in args.set)))


def cmd_plan(args):
    target, blocks, notes = plan_write(args.current.read_bytes(), args.image.read_bytes(), args.allow_factory_write)
    emit(dict(blocks=[f"{b:#08x}" for b in blocks], notes=notes, target_sha256=sha256(target)))


def cmd_helpers(args):
    raw = args.input.read_bytes()
    if acttest.is_acttest(raw):
        members, _ = acttest.parse(raw)
        found = []
        for m in members:
            data = raw[m["offset"]:m["offset"] + m["size"]]
            if package.is_package(data):
                found += package.adfus_helpers(data, m["name"] + package.NESTED_SUFFIX + "/")
    else:
        require(package.is_package(raw), f"{args.input} is not an Actions .fw package or ACTTEST0 container")
        found = package.adfus_helpers(raw)
    require(found, "no ADFUS helper listed in this package's manifest")
    args.output.mkdir(parents=True, exist_ok=True)
    listing = []
    for h in found:
        if "error" in h:
            listing.append(h)
            continue
        target = args.output / h["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        write_new(target, h["data"])
        listing.append(dict(path=h["path"], output=str(target), address=f"{h['address']:#x}",
                            number_c=h["number_c"], bytes=len(h["data"]), sha256=sha256(h["data"]),
                            cpu="MIPS (ATS282x; not usable by atstool)" if h["address"] >= MIPS_KSEG
                            else "C-SKY (ATS283x)",
                            known=KNOWN_HELPERS.get(sha256(h["data"]))))
    emit(listing)


def _helper(args):
    helper = args.helper.read_bytes()
    warning = check_helper(helper, args.helper_address)
    if warning:
        print(f"warning: {warning}", file=sys.stderr)
    return helper


def _session(args):
    from . import usb
    require(sys.platform.startswith("linux") or args.any_os, "USB access is only tested on Linux (--any-os to try)")
    device = usb.find_device(args.bus, args.address)
    return usb, device


def _identify(usb, link, helper, args):
    _, identity = usb.start_helper(link, helper, args.helper_address)
    if identity["jedec_id"] not in usb.TESTED_JEDEC:
        require(args.allow_untested_flash, f"flash chip {identity['jedec_id']} is untested; "
                                           "pass --allow-untested-flash to continue")
    require(identity["capacity_bytes"], f"cannot tell the flash size from JEDEC ID {identity['jedec_id']}")
    return info, identity


def cmd_info(args):
    helper = _helper(args)
    usb, device = _session(args)
    with usb.open_link(device, args.detach_kernel_driver) as link:
        info, identity = usb.start_helper(link, helper, args.helper_address)
    emit(dict(identity, bus=device.bus, address=device.address))


def cmd_dump(args):
    helper = _helper(args)
    require(not args.output.exists(), f"{args.output} already exists")
    usb, device = _session(args)
    print("Reading the whole flash twice (read-only). Do not unplug.", file=sys.stderr)
    with usb.open_link(device, args.detach_kernel_driver) as link:
        info, identity = _identify(usb, link, helper, args)
        image = usb.read_flash_twice(link, info, identity["capacity_bytes"])
    write_new(args.output, image)
    Path(f"{args.output}.sha256").write_text(f"{sha256(image)}  {args.output.name}\n")
    emit(dict(identity, output=str(args.output), bytes=len(image), sha256=sha256(image), reads_agree=True))


def cmd_write(args):
    helper = _helper(args)
    new = args.image.read_bytes()
    if args.expect_sha256:
        require(sha256(new) == args.expect_sha256.lower(), f"{args.image} SHA-256 is {sha256(new)}")
    flashimage.Flash(new)
    args.backup_dir.mkdir(parents=True, exist_ok=True)
    usb, device = _session(args)
    with usb.open_link(device, args.detach_kernel_driver) as link:
        info, identity = _identify(usb, link, helper, args)
        print("Reading the current flash twice for a backup ...", file=sys.stderr)
        current = usb.read_flash_twice(link, info, identity["capacity_bytes"])
        backup = args.backup_dir / f"backup-{time.strftime('%Y%m%d-%H%M%S')}-{sha256(current)[:12]}.bin"
        write_new(backup, current)
        print(f"Backup saved to {backup}", file=sys.stderr)
        target, blocks, notes = usb.plan_write(current, new, args.allow_factory_write)
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
        if not blocks:
            emit(dict(identity, backup=str(backup), blocks=[], notes=notes, result="flash already matches"))
            return
        print("WRITING FLASH blocks " + ", ".join(f"{b:#08x}" for b in sorted(blocks, reverse=True))
              + ". Do not unplug until this finishes.", file=sys.stderr)
        results = usb.write_blocks(link, info, current, target, blocks)
    emit(dict(identity, backup=str(backup), backup_sha256=sha256(current), target_sha256=sha256(target),
              blocks=results, notes=notes,
              next_step="unplug, power-cycle the speaker and test; restore with `write` and the backup if needed"))


def cmd_bt_plist(args):
    emit(bt_plist.inspect(args.input.read_bytes(), history=args.history))


def build_parser():
    parser = argparse.ArgumentParser(prog="atstool", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    def usb_options(p):
        p.add_argument("--helper", type=Path, required=True,
                       help="C-SKY flash helper, e.g. mp_usb_andes.bin from `just extract-helper PACKAGE`")
        p.add_argument("--helper-address", type=lambda v: int(v, 0), default=HELPER_ADDRESS,
                       help=f"helper load/run address from its ADFUS row (default {HELPER_ADDRESS:#x})")
        p.add_argument("--bus", type=int)
        p.add_argument("--address", type=int)
        p.add_argument("--detach-kernel-driver", action="store_true")
        p.add_argument("--allow-untested-flash", action="store_true",
                       help="continue with a flash chip other than the tested GD25Q16")
        p.add_argument("--any-os", action="store_true", help=argparse.SUPPRESS)

    p = sub.add_parser("info", help="[USB] start the helper and identify the flash chip (read-only)")
    usb_options(p)
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("dump", help="[USB] read the whole flash twice and save it (read-only)")
    p.add_argument("output", type=Path)
    usb_options(p)
    p.set_defaults(func=cmd_dump)

    p = sub.add_parser("write", help="[USB] WRITE changed sdfs (and opt-in factory) blocks of a flash image")
    p.add_argument("image", type=Path)
    p.add_argument("--backup-dir", type=Path, default=Path("backups"))
    p.add_argument("--allow-factory-write", action="store_true",
                   help="also rewrite the factory-properties block (Bluetooth name etc.)")
    p.add_argument("--expect-sha256", help="refuse unless IMAGE has this SHA-256")
    usb_options(p)
    p.set_defaults(func=cmd_write)

    p = sub.add_parser("plan", help="offline: which blocks `write` would rewrite to turn CURRENT into IMAGE")
    p.add_argument("current", type=Path)
    p.add_argument("image", type=Path)
    p.add_argument("--allow-factory-write", action="store_true")
    p.set_defaults(func=cmd_plan)

    p = sub.add_parser("decode", help="decode a flash dump, .fw package, ACTTEST0 container or AOTA image "
                                      "into a directory (autodetected)")
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    p.set_defaults(func=cmd_decode)

    p = sub.add_parser("helpers", help="extract the ADFUS flash helpers named by a .fw package's manifest")
    p.add_argument("input", type=Path, help=".fw package or ACTTEST0 container")
    p.add_argument("output", type=Path, help="directory for the helper files")
    p.set_defaults(func=cmd_helpers)

    p = sub.add_parser("repack", help="rebuild a flash image, .fw package or ACTTEST0 container from a decoded "
                                      "directory")
    p.add_argument("directory", type=Path)
    p.add_argument("output", type=Path)
    p.set_defaults(func=cmd_repack)

    p = sub.add_parser("factory", help="list or change factory properties (BT_NAME, ...) in a flash image")
    p.add_argument("image", type=Path)
    p.add_argument("output", type=Path, nargs="?")
    p.add_argument("--set", metavar="NAME=VALUE", action="append", default=[])
    p.set_defaults(func=cmd_factory)

    p = sub.add_parser("bt-plist", help="inspect stored Bluetooth pairings offline (link keys redacted)")
    bt_plist.add_arguments(p)
    p.set_defaults(func=cmd_bt_plist)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args) or 0
    except (ValueError, RuntimeError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
