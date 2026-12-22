# atstool recipes. Run `just setup` once. USB recipes need the speaker in update (ADFU) mode; see README.md.

python := if path_exists(".venv/bin/python") == "true" { ".venv/bin/python" } else { "python3" }
# The flash helper the USB recipes upload; get it with `just extract-helper PACKAGE`. Override with
# `just helper=PATH ...`, and pass `--helper-address ADDR` if its ADFUS address is not 0x69000.
helper := "helper/mp_usb_andes.bin"

default:
    @just --list

# Create .venv with pyusb and numpy (add `av` to read non-WAV audio in act-encode).
setup:
    python3 -m venv .venv
    .venv/bin/pip install -r requirements.txt

# Run the offline test suite. Optionally: ATSTOOL_FW=<pkg.fw> ATSTOOL_FLASH=<dump.bin> just test
[group('tests')]
test:
    {{python}} -m unittest discover -s tests -v

# Install the udev rule so the speaker in update mode is usable without root (asks for sudo).
[group('udev')]
install-udev:
    sudo install -m 0644 udev/50-actions-adfu.rules /etc/udev/rules.d/
    sudo udevadm control --reload-rules

# [USB, read-only] Start the flash helper and identify the flash chip.
[group('atstool')]
info *flags:
    {{python}} -m atstool info --helper '{{helper}}' {{flags}}

# [USB, read-only] Read the whole flash twice and save it if both reads agree (also writes OUTPUT.sha256).
[group('atstool')]
dump output *flags:
    mkdir -p "$(dirname '{{output}}')"
    {{python}} -m atstool dump '{{output}}' --helper '{{helper}}' {{flags}}

# Decode a flash dump, vendor .fw package, ACTTEST0 container or AOTA image (autodetected) into a directory.
[group('atstool')]
decode input output:
    {{python}} -m atstool decode '{{input}}' '{{output}}'

# Rebuild a flash image, .fw package or ACTTEST0 container from a decoded directory (edit files in it first).
[group('atstool')]
repack directory output:
    {{python}} -m atstool repack '{{directory}}' '{{output}}'

# Offline: show which 64 KiB blocks `write` would rewrite to turn CURRENT (e.g. your dump) into IMAGE.
[group('atstool')]
plan current image *flags:
    {{python}} -m atstool plan '{{current}}' '{{image}}' {{flags}}

# [USB, WRITES FLASH] Back up the chip into backups/, then rewrite the sdfs blocks that differ from IMAGE.
# Add --allow-factory-write to also write the factory-properties block (Bluetooth name).
[group('atstool')]
write image *flags:
    {{python}} -m atstool write '{{image}}' --helper '{{helper}}' {{flags}}

# List the factory properties (BT_NAME, volumes, ...) of a flash image.
[group('atstool')]
factory image:
    {{python}} -m atstool factory '{{image}}'

# Inspect stored Bluetooth pairings offline; add --history for older snapshots.
[group('atstool')]
bt-plist input *flags:
    {{python}} -m atstool bt-plist '{{input}}' {{flags}}

# New flash image with BT_NAME=NAME and BT_LE_NAME=NAME_LE. Write it with: just write OUTPUT --allow-factory-write
[group('atstool')]
bt-name image name output:
    {{python}} -m atstool factory '{{image}}' '{{output}}' --set 'BT_NAME={{name}}' --set 'BT_LE_NAME={{name}}_LE'

# Convert an .act voice prompt to a 16 kHz mono WAV.
[group('act-tools')]
act-decode input output:
    {{python}} act-tools/act.py decode '{{input}}' '{{output}}'

# Convert audio to an .act prompt; peak normalised to PEAK dBFS (stock prompts peak near -11).
[group('act-tools')]
act-encode input output peak="-11":
    {{python}} act-tools/act.py encode '{{input}}' '{{output}}' --peak-dbfs '{{peak}}'

# The EarFun UBoom L 1.2.7 package gives helper/mp_usb_andes.bin (load address 0x69000, SHA-256 7bedab97...).
# Extract the flash helpers a .fw package's manifest lists (ADFUS table), with load address and SHA-256.
[group('helper')]
extract-helper package outdir="helper":
    {{python}} -m atstool helpers '{{package}}' '{{outdir}}'

# The listing's annotations are for the 9,536-byte EarFun helper (SHA-256 7bedab97...).
# Regenerate the annotated helper disassembly; needs a C-SKY objdump (see helper/README.md).
[group('helper')]
disasm-helper objdump="csky-elf-objdump" output="helper/mp_usb_andes.S":
    {{python}} scripts/disasm_helper.py '{{helper}}' --objdump '{{objdump}}' -o '{{output}}'

# Re-derive atstool/data/actions-cipher-matrix.json from the public SDK's paired zephyr.bin files.
[group('scripts')]
derive-matrix bin_orig bin_enc:
    {{python}} scripts/derive_cipher_matrix.py '{{bin_orig}}' '{{bin_enc}}'
