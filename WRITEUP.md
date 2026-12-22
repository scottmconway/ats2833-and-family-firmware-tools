# Customising the startup sound of an Anker Soundcore 2

How the firmware of an Anker Soundcore 2 (A3105, Micro-USB, Actions ATS2833) was backed up, decrypted, edited
and written back over USB, without opening the speaker. The tools are in this repository; see the
[README](README.md) for how to use them.

**Result:** the flash can be dumped, decrypted and parsed; prompts can be replaced with any audio; and the
Bluetooth name can be changed. Everything is written back over USB, every step is verified, and every change
can be undone. Tried on the speaker:
- a custom startup sound;
- silent power-on and power-off;
- Bluetooth connect/disconnect prompts at a third of their volume;
- a new Bluetooth name;
- restoring stock.

## 1. Hardware and recovery mode

- **Recovery mode:** hold **Bluetooth + Volume-down** while plugging in USB. The speaker enumerates as
  `10d6:10d6` (Actions Semiconductor): one vendor interface (`ff/ff/ff`) with bulk OUT `0x02` and bulk IN
  `0x81`, 512-byte packets.
- **After any USB error:** power-cycle and start a fresh session. One empty read leaves the session unusable.
- **Transport:** USB mass-storage framing. A 31-byte command block goes out, optional data follows, and a
  13-byte status block comes back. Inside the command block is a proprietary Actions command, `0xCD` followed
  by a sub-command at byte 1, a 32-bit little-endian length at byte 5 and a 32-bit address at byte 9.
- **The mask ROM** offers only RAM access: `CD/13` writes RAM, `CD/93` reads it, `CD/20` runs code. Flash
  access needs a helper program in RAM.

## 2. The key lead: a related speaker with a working flasher

Anker's own update package for this model (V053) carries a MIPS loader, and this speaker refused it: it is a
C-SKY CK802 chip, not MIPS. The breakthrough was [`jcll/uboom-flasher`](https://github.com/jcll/uboom-flasher),
which backs up the EarFun UBoom L, another **ATS2833** speaker.

Why it applied here:

- **Same identity.** Its protocol notes give the same `CC` identity reply as our speaker.
- **Same memory window.** Our speaker refused RAM reads at the MIPS loader's address but answered at
  `0x69000`. That is exactly where uboom-flasher uploads its helper.
- **Independent confirmation.** EarFun's 1.2.7 update package contains a SQLite manifest with the row
  `ADFUS('mp_usb_andes.bin', 0x69000, 0x69000)`: the same helper and address. A public ATS2853P2 SDK
  ([`Betonchero/zephyr-ats2853p2`](https://github.com/Betonchero/zephyr-ats2853p2), a C-SKY build) maps it
  to `0x69000` too.

So no new helper was written. Actions' own flash helper, `mp_usb_andes.bin` from the EarFun package, is reused
(9,536 bytes, SHA-256 `7bedab97…334df1f`). uboom-flasher's source and protocol notes were the reference for the
command sequence.

## 3. Bringing the helper up

Each stage was tried in a fresh recovery session and had to succeed before the next one was built.

1. **Find usable RAM.** ROM reads of `0x60000–0x7FFFF` returned untouched power-on noise: RAM, covering the
   helper's image, its zeroed area and its 16 KiB buffer at `0x60000`.
2. **Upload without running it.** `CD/13` in 4096-byte chunks to `0x69000`, then read back with `CD/93`: the
   hash matched.
3. **Run it and identify the flash.** `CD/20` at `0x69000`, wait 0.1 s, then helper command `16` (init) and
   `15` (512-byte storage info). JEDEC ID `c8 40 15`: a **GigaDevice GD25Q16, 2 MiB SPI NOR**, the same part
   as in the UBoom L.
4. **Back up.** `14` sends the info block back to the helper; then the whole chip is read **twice** with
   `90` (addresses in 512-byte sectors, 64 KiB per request), and saved only if both reads agree.
5. **Write**, one 64 KiB block at a time: read and compare; erase `17`; write `10`; CRC-32 check `30` with
   the payload `<III>` (byte address, length, crc32); read back and compare; then one dummy sector write at
   `0xFF000000`, as the vendor sequence does. No restart command is sent; the user power-cycles instead.

One bug on the way: the first write erased and wrote the block, then timed out at the CRC check.
uboom-flasher puts the 12-byte payload length in the command block, where we had put 0.

## 4. Flash layout

| Range | Contents |
| --- | --- |
| `0x000000` | mbrec (boot record), 4 KiB, encrypted 32-byte blocks |
| `0x011000–0x0D5E72` | Zephyr application, encrypted 34-byte records |
| `0x121000–0x187264` | **sdfs** (prompts and DSP files), encrypted 34-byte records |
| `0x1E0000` | factory properties, plain text (`BT_NAME`, `VOICE_VOLUME`, …) |
| `0x1F0000` | NVRAM: Bluetooth address, pairings, volume (changes at run time) |

Zephyr hard-codes the sdfs base (`0x121000`). Nothing outside sdfs stores its size or a checksum of it, so
sdfs can be changed on its own.

## 5. The flash cipher

The dump was encrypted. A public SDK made it solvable.

- **Paired files.** The ATS2853P2 SDK repository contains its build output twice: `bin_orig/zephyr.bin`
  (plaintext) and `bin/zephyr.bin` (encrypted for flash), laid out in 34-byte records: 32 data bytes plus 2
  check bytes.
- **The model.** Treat each 32-byte block as a 256-bit vector and test whether encryption is **linear over
  GF(2)**: `c = A·p ⊕ K`.
- **Getting K.** The plaintext image header has an all-zero block at offset `0x40`, so its ciphertext is `K`.
- **Solving for A.** Gaussian elimination over thousands of (plaintext, ciphertext ⊕ K) pairs gave full rank
  and no contradictions: the cipher is a fixed 256×256 bit matrix plus a key
  (`scripts/derive_cipher_matrix.py` rebuilds it).
- **A is shared, K is per board.** On the speaker, `K` is the ciphertext at `flash[0x40:0x60]` (the boot
  record has the same zero block). Decrypting gives the `ACTH…HTCA` firmware header, the boot record, and an
  sdfs whose checksums all verify. EarFun's images use the same scheme.
- **Check bytes.** The 2 check bytes per record match no standard CRC-16. They turned out to be an **affine
  GF(2) function of the 32 ciphertext bytes**, which `atstool` learns from each dump's own sdfs records
  (rank 257, consistent across all 12,306 records).
- **End marker.** zephyr and sdfs each end with one record whose check bytes deliberately don't match, then
  zeros up to a 512-byte boundary.
- **Round trip.** Decrypt → re-encrypt → regenerate the check bytes reproduces every record byte for byte.

### How the SDK produces it

The matrix was found from data alone. Later, the SDK's own encryptor confirmed why the model fits.
[`build_firmware.py`](https://github.com/Betonchero/zephyr-ats2853p2/blob/3816894bbdae3ad84909108916eb80e9bc8b628c/scripts/support/actions/build_firmware.py#L483-L508) runs `encrypt_tool -i FILE -o FILE -e EFUSE_BIN -b BLOCK_SIZE`
on the images that go to flash. The tool ships as [Windows](https://github.com/Betonchero/zephyr-ats2853p2/blob/3816894bbdae3ad84909108916eb80e9bc8b628c/scripts/support/actions/utils/windows/encrypt_tool.exe),
[Linux x86](https://github.com/Betonchero/zephyr-ats2853p2/blob/3816894bbdae3ad84909108916eb80e9bc8b628c/scripts/support/actions/utils/linux-x86/encrypt_tool) and [Linux x86-64](https://github.com/Betonchero/zephyr-ats2853p2/blob/3816894bbdae3ad84909108916eb80e9bc8b628c/scripts/support/actions/utils/linux-x86_64/encrypt_tool)
binaries, without source. Disassembling the x86-64 build shows:

- **Key material.** It reads a 64 KiB efuse image and folds bits of it into a **32-bit seed**.
- **Cipher.** A 32-bit shift register with plaintext feedback, **reset to the seed at the start of every
  block**. For each byte, the keystream byte is a linear (XOR) function of the register and `c = p ⊕ ks`.
  The register then shifts left by one and its low two bits are refilled from register and plaintext bits.

Every step is XOR and shifts, and each block starts from the same state. Each block's ciphertext is therefore
`A·p ⊕ K`, where `A` is fixed and `K` (the ciphertext of a zero block) depends only on the seed. Because
plaintext feeds forward only, `A` is byte lower-triangular with an identity diagonal: each ciphertext byte
depends on its own plaintext byte and the earlier ones in the block. The solved matrix has exactly that
shape. Boards with different efuse seeds therefore share `A` and differ only in `K`, which is read from the
image.

## 6. The sdfs file system

Plaintext layout; checksums are sums of little-endian 32-bit words, mod 2³².

- **Header (32 bytes):** `sdfs.bin\0\0\0\0`, file count, total size, 0, directory checksum, data checksum.
- **Directory:** one 32-byte entry per file: name (12 bytes), offset, size, 8 zero bytes, the file's
  checksum over `size // 4` words.
- **Files:** 64-byte aligned, in offset order, zero-padded. An unchanged repack preserves the stock layout
  byte for byte. A fresh rebuild drops extra gaps, so file offsets can change even when the contents don't.

The startup prompt is `welcome.act`. The firmware's prompt table lists `welcome.act`, `poweroff.act`,
`btcntd.act`, `btdisc.act`, …

## 7. The `.act` audio codec

An `.act` file is the 2 bytes `e1 d3`, then 20-byte frames of 10 ms each.

- **Identifying it.** The SDK ships the decoder as a library with scrambled symbol names, but its debug
  information still names `ACELPNET_5K0/6K5/8K5/16K0`, and its bit-layout table matches the **16 kbit/s mode
  of ACELP.net (Sipro)**. FFmpeg decodes that as `sipr`: 16 kHz mono, 160 samples per frame.
- **Bit order.** Swap the bytes of each 16-bit word to get FFmpeg's packet. FFmpeg then decodes all 44 stock
  prompts.
- **Codec.** `act-tools/act.py` is a numpy port of FFmpeg's `sipr16k` decoder (≥ 94.9 dB SNR against FFmpeg on
  every stock prompt) plus an analysis-by-synthesis CELP encoder that tracks that decoder's state. The
  encoder reaches about 18–19 dB SNR on speech and 14 dB on a chime; a sharp click straight after silence
  comes out softer. Stock prompts peak around −11 dBFS.

## 8. Factory properties and the Bluetooth name

- `BT_NAME` and `BT_LE_NAME` are plain-text records in the factory block at `0x1E0000`.
- The block ends in a 24-byte `NVRG` trailer (seq, segment size, data length, checksum). The NVRAM block has
  30 more segments in the same format; with 31 samples, a sweep of standard CRC-32 variants found it: **zlib
  CRC-32 over the segment up to the checksum field**.
- Records start with a hash of the name, whose algorithm is unknown, so existing values can be changed but
  new properties cannot be added.

## 9. Vendor `.fw` packages

Decoding Anker's and EarFun's update packages gave the helper, the reference audio and the manifest.

- **Container:** a 16-byte header (`100TMFWFSTCA` + the FAT image size), a FAT32 volume (OEM name
  `ACTS-FWT001`), then an optional trailer. Some packages, including nested ones, are XOR `0x38` as a whole.
- **Files** in the FAT are either XOR `0x38` encoded, or **encrypted modules**: a 512-byte header holding an
  RC4-encrypted block with a folded checksum, from which a K-233 elliptic-curve key exchange gives the
  RC4 key for the body.
- **The trailer** is an **FWU** wrapper around the SQLite manifest: the same 512-byte header style, plus two
  crypto blocks inside the body that carry the key material, also ending in RC4.
- Neither header stores a length or digest of the body, so re-encrypting a modified file with its original
  header and key gives a file that decodes cleanly. Whether the vendor updater accepts such a package has not
  been tested.

A `.fw` file therefore has up to three independent layers, and a given file carries only some of them:

| Layer | Applies to | Undone by |
| --- | --- | --- |
| XOR `0x38` | the whole package (some vendors), and every plain FAT file | XOR again |
| Encrypted module / FWU | some FAT files (module), the manifest trailer (FWU) | RC4 with the key recovered from the 512-byte header |
| Flash cipher (§5) | under the XOR, in packages that carry flash-ready images (EarFun UBoom L, ATS2853P2 SDK, Creative Pebble X/Nova): `mbrec.bin` as 32-byte blocks, `zephyr.bin`/`sdfs.bin` as 34-byte records (or plain blocks) | the matrix, with `K` from `mbrec.bin[0x40:0x60]` |

The flash-cipher files are exactly what the updater writes to flash. The other files (`att_card*.bin`,
`sp_card*.bin`, `nvram.bin`, the helper) are plaintext under the XOR. Two related containers turned up in the
survey. **ACTTEST0** production-test bundles hold a member directory with CRC-32s plus header and data
CRC-32s, and often contain a `.fw` package. **AOTA** OTA images are the SDK's `build_ota_image.py` format; the
JBL Flip 7 download stores it as 34-byte lines, with a flash-encrypted `TEMP.bin` that holds an installer and
LZMA chunks. `just decode` handles all three containers.

## 10. Open questions

- What the `.act` header bytes `e1 d3` mean (the encoder copies them).
- What helper command `14` and the final dummy-sector write actually do (copied from the vendor sequence).
- Growing sdfs so that later files move: implemented and checked offline (the result decodes cleanly with
  the end marker moved), but not yet flashed to a speaker. All the hardware tests replaced files in place.
