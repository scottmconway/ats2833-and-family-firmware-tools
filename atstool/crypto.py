"""Actions encrypted-file ("module") and FWU wrappers: decoding, and re-encoding with an existing header's keys.

Both wrappers start with a 512-byte header (magic, u32 total size, u32 block size 512, 18-byte version signature)
and carry every key they need: a masked RC4 key unmasked by a binary-curve (sect233/sect163) point multiplication.
Re-encoding keeps the original header and keys and only replaces the body; neither header type holds a body
length (besides the plain size field at offset 16) or a body digest.

Format references:
https://github.com/mcirsta/ATJ227X_firmware_tools (Rockbox-derived FWU decoder)
https://github.com/LemonHaze420/d320-ats2853-fw (module wrapper layout)
"""

import struct


MAGIC = bytes.fromhex("112233445566778899aabbccddeeff75")
MODULE_SIGNATURE = bytes.fromhex("cde0e507f174e7c1bc4ab32993c220cc9820")
FWU_SIGNATURE = bytes.fromhex("7ee13fadf8b02eaf6749b9855f634e5e8e2e")
BLOCK_A_TABLE = bytes.fromhex(
    "162b01e40e3dc1df0f358ff5e248a02e1c6a57ea6d9ae203ece8849c87cabacf"
    "db5c6ff23272e95042061be99d8fa4ff666459b7d0153c422725524783097c55"
    "1dc112fa7caaf860c6653af31344a75ec7227e91df98f28a082c32776a72ff3d"
    "a6130cbe3e4be976358593919b251410084939a99a9c061c4bf9ae1294fa0855"
    "aa055810298076e4ac4b67dcdf87196d42667c8cf78d012935bac7604de1b7d3"
    "e7e3b0673e38406776d8a7d3d472a470b63151a0404fafab528cf7f87498afbe"
    "6e23d747a15d1b4ea297d9c22679b9f8ae5e046dd5d0a7986aceaa5fe4f9b8d2"
    "be1ecc55cb700f6f8128cbf88c5d7e55d327c9a985a6c0f579edc07b1c36c3bd"
    "a58ea87760e039cd9a65608b33fc2b49a8ca67ba44aff9295d713085e0e516e0"
    "2544c2ab42f34826013f0959f57fdece492338c655d147c65bee9b6a9d0d723c"
    "3639f9ddf1d38470e905121062cb6ebc3fcb3473f66fc4170de8eb255cdfa086"
    "8cc3b94abb7e38c11708d0930f3ecf2771a072e7ee7b41334dfbaf5c55f7dcd9"
    "f2147deae308d6d3a0fa52171b10ce70b6b9cfb4259b4253672b577cff72a183"
    "cd08d311ae309c0a012573457afe78e9f63f5d0a359f45480448fe81c2c48241"
    "dea2b1676a3b5b0c06b46ee60e15ef123c7cd749f39c5b06f12b45ec9945af10"
    "176066498575023daee415a8d7dfb795a32db35519463d62880866f94ab3a33e"
    "857920afeda741a28fa884934688b01e88580b16c6284b017d8d54611d5794fb"
    "846beaa486981b5edb53cdf60b44f0a9b0cd1fda5ed0eab1e170df1644c2d097"
    "f9ca8893f64c12a3912f169f7bef2a7c47f1bf16d67bfc4991d9ee84a8ed84fb"
    "2d842d0c4eadee2681b26127143a9a322ff6aca7c6aa573702239426d3e51284"
    "dc5343769179f683ef4a4cd831767db4e3b2785c9df4f771f9d7db64ad8b3662"
    "2cd538329e7bb3ca83b39878469bf669a057db828a3baa69011af41d808fa819"
    "78e256797838b4095c8d14f1357a23a1e183aaf9be5b813adc8347f9d1e42484"
    "fd51b88af5e370eeb4a65557b5e3b92efa264801cd4a79706176d6e9cd406364"
    "1fdde46e39b33e3d28e4f60b6c7aa90dcdd45e33f703de7451d3e06958485f80"
    "8f736116e71c1734147a93ba3abc2161a954e78976f7b586187630264350e891"
    "6ba8d99a8fe1799d9f13f716f7e1ebd7d55ea7454a7e6e3b62aa85a2fba12f47"
    "9dcff0cc91b93cb479e56822aa1d2e5c863b2a283e88d1c2c9323b97a7d748c4"
    "65dd1ba2ba20d42138400c1840772e55b57865c92e2d5a4341d59e7168760766"
    "fc1c26df18a7e45a539b504776c5e1ff4b10291f5c5758c1c3b1f7dd24d1af13"
    "b113fb2a06cfc54758a0bd0cf2bb3dcb0191a3c94eb6763522ec847ce10bb9c4"
    "ae1bf684bf7640656c1f2abe0195bdaa09f28646b1526b24478f4b4d98955642"
)
BLOCK_B_TABLE = bytes.fromhex("20f9d756302455a97ad725e5edf8b43641c551af")
Point = tuple[int, int] | None
XOR38 = bytes(value ^ 0x38 for value in range(256))


def xor38(data: bytes) -> bytes:
    """The bytewise XOR 0x38 used for most files in a .fw package (its own inverse)."""
    return data.translate(XOR38)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def xor_bytes(left: bytes, right: bytes) -> bytes:
    require(len(left) == len(right), "XOR operands have different lengths")
    return bytes(a ^ b for a, b in zip(left, right))


def folded_checksum(data: bytes) -> bytes:
    result = bytearray(20)
    for position, value in enumerate(data):
        result[position % 20] ^= value
    return bytes(value ^ 255 for value in result)


def rc4(data: bytes, key: bytes) -> bytes:
    require(bool(key), "empty RC4 key")
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 255
        state[i], state[j] = state[j], state[i]
    i = j = 0
    result = bytearray(data)
    for position in range(len(result)):
        i = (i + 1) & 255
        j = (j + state[i]) & 255
        state[i], state[j] = state[j], state[i]
        result[position] ^= state[(state[i] + state[j]) & 255]
    return bytes(result)


class BinaryCurve:
    def __init__(self, bits: int):
        require(bits in (163, 233), "unsupported binary curve")
        self.bits = bits
        self.a = int(bits == 163)
        self.polynomial = (
            (1 << 233) | (1 << 74) | 1
            if bits == 233
            else (1 << 163) | (1 << 7) | (1 << 6) | (1 << 3) | 1
        )

    def reduce(self, value: int) -> int:
        while value.bit_length() > self.bits:
            value ^= self.polynomial << (value.bit_length() - self.bits - 1)
        return value

    def multiply(self, left: int, right: int) -> int:
        result = 0
        while right:
            if right & 1:
                result ^= left
            right >>= 1
            left = self.reduce(left << 1)
        return result

    def inverse(self, value: int) -> int:
        require(value != 0, "invalid curve point: division by zero")
        u, v, g, h = value, self.polynomial, 1, 0
        while u != 1:
            require(u != 0, "non-invertible curve coordinate")
            shift = u.bit_length() - v.bit_length()
            if shift < 0:
                u, v, g, h = v, u, h, g
                shift = -shift
            u ^= v << shift
            g ^= h << shift
        return self.reduce(g)

    def add(self, left: Point, right: Point) -> Point:
        if left is None:
            return right
        if right is None:
            return left
        x, y = left
        u, v = right
        if x == u:
            if y != v or x == 0:
                return None
            slope = x ^ self.multiply(y, self.inverse(x))
            new_x = self.multiply(slope, slope) ^ slope ^ self.a
            new_y = self.multiply(x, x) ^ self.multiply(slope ^ 1, new_x)
        else:
            slope = self.multiply(y ^ v, self.inverse(x ^ u))
            new_x = self.multiply(slope, slope) ^ slope ^ x ^ u ^ self.a
            new_y = self.multiply(slope, x ^ new_x) ^ new_x ^ y
        return new_x, new_y

    def shared_key(self, scalar: int, point: tuple[int, int]) -> bytes:
        x, y = point
        require(
            scalar > 0
            and scalar.bit_length() <= 8 * ((self.bits + 7) // 8)
            and x.bit_length() <= self.bits
            and y.bit_length() <= self.bits,
            "invalid curve coordinates or scalar",
        )
        square = self.multiply(x, x)
        require(
            self.multiply(y, y) ^ self.multiply(x, y)
            == self.multiply(square, x) ^ (square if self.a else 0) ^ 1,
            "public key is not on the expected curve",
        )
        result = None
        while scalar:
            if scalar & 1:
                result = self.add(result, point)
            scalar >>= 1
            point = self.add(point, point)
        require(result is not None, "curve multiplication produced infinity")
        count = (self.bits + 7) // 8 - 1
        return result[0].to_bytes(32, "little")[:count] + result[1].to_bytes(
            32, "little"
        )[:32 - count]


def check_wrapper(blob: bytes) -> None:
    require(len(blob) >= 512 and blob.startswith(MAGIC), "invalid wrapper header")
    size, block_size = struct.unpack_from("<II", blob, 16)
    require(size == len(blob), "wrapper size does not match the file")
    require(block_size == 512, "unsupported wrapper block size")


def _module_body_key(blob: bytes) -> bytes:
    check_wrapper(blob)
    require(blob[24:42] == MODULE_SIGNATURE, "unsupported encrypted module version")
    header = bytearray(blob[:512])
    header[42:492] = rc4(header[42:492], header[494:510])
    require(
        folded_checksum(header[42:492]) == header[492:512],
        "module header checksum mismatch",
    )
    require(
        header[58] == 3
        and struct.unpack_from("<H", header, 151)[0] == 221
        and header[374] == 2
        and header[415] == ord("m"),
        "unsupported module key layout",
    )
    point = (
        int.from_bytes(header[91:121], "little"),
        int.from_bytes(header[121:151], "little"),
    )
    mask = bytes(header[399:415] + header[399:413])
    scalar = int.from_bytes(xor_bytes(header[462:492], mask), "little")
    key = xor_bytes(header[59:91], BinaryCurve(233).shared_key(scalar, point))
    return (
        key[16:]
        + bytes.fromhex("73fbecabd97d674e80224f4423d30dfe")
        + key[:16]
        + bytes.fromhex("29230581e0ee8446ac7c0ee2b2e36c5d")
    )


def decode_module(blob: bytes) -> bytes:
    return rc4(blob[512:], _module_body_key(blob))


def encode_module(original: bytes, plain: bytes) -> bytes:
    """A module holding PLAIN, encrypted with ORIGINAL's header and key (only the size field changes)."""
    key = _module_body_key(original)
    header = bytearray(original[:512])
    struct.pack_into("<I", header, 16, 512 + len(plain))
    return bytes(header) + rc4(plain, key)


def _fwu_layout(blob: bytes) -> tuple[bytes, int, int]:
    """(RC4 body key, block A offset, block B offset) after verifying every FWU v3 header check."""
    check_wrapper(blob)
    require(blob[24:42] == FWU_SIGNATURE, "unsupported FWU version (only v3 is supported)")
    a_index, b_index = blob[494] & 15, blob[510] & 15
    a_offset, b_offset = (a_index + 2) * 512, (a_index + b_index + 5) * 512
    require(b_offset + 512 <= len(blob), "FWU crypto blocks are outside the input")
    block_a = bytearray(blob[a_offset:a_offset + 1024])
    require(len(block_a) == 1024, "truncated FWU block A")
    table_offset = (block_a[1002] & 31) * 32
    check = xor_bytes(
        block_a[1004:1024], BLOCK_A_TABLE[table_offset:table_offset + 20]
    )
    key_a = check + check[:12]
    block_a[4:996] = bytes(
        value ^ key_a[i % 32] ^ BLOCK_A_TABLE[i]
        for i, value in enumerate(block_a[4:996])
    )
    require(folded_checksum(block_a[3:1004]) == check, "FWU block A checksum mismatch")
    require(struct.unpack_from("<H", block_a, 286)[0] == 1, "invalid FWU block A tag")
    require(block_a[276] in (2, 3), "unsupported FWU curve size")
    bits = 233 if block_a[276] == 2 else 163
    coordinate_size = (bits + 7) // 8
    curve_tag_offset = 1008 - (2 * coordinate_size + 38)
    require(
        block_a[curve_tag_offset] == (4 if bits == 233 else 5),
        "FWU curve tags disagree",
    )

    block_b = bytearray(blob[b_offset:b_offset + 512])
    key_b = xor_bytes(block_b[492:], BLOCK_B_TABLE)
    block_b[3:492] = rc4(block_b[3:492], key_b)
    require(
        folded_checksum(block_b[:492]) == xor_bytes(key_b, block_a[4:20] + block_a[4:8]),
        "FWU block B checksum mismatch",
    )
    require(struct.unpack_from("<H", block_b, 3)[0] == 1, "invalid FWU block B tag")
    scalar_offset = struct.unpack_from("<H", block_b, 13)[0] + 16
    require(scalar_offset + coordinate_size <= 492, "invalid FWU scalar offset")
    scalar = int.from_bytes(
        block_b[scalar_offset:scalar_offset + coordinate_size], "little"
    )
    require(blob[58] == 3, "invalid FWU key tag")
    point = (
        int.from_bytes(blob[91:91 + coordinate_size], "little"),
        int.from_bytes(blob[91 + coordinate_size:91 + 2 * coordinate_size], "little"),
    )
    key = xor_bytes(blob[59:91], BinaryCurve(bits).shared_key(scalar, point))
    header = bytearray(blob[:512])
    offset = 91 + 2 * coordinate_size
    swapped_key = bytearray(key)
    swapped_key[0], swapped_key[16] = swapped_key[16], swapped_key[0]
    header[offset:] = rc4(header[offset:], swapped_key)
    position = struct.unpack_from("<H", header, offset)[0]
    require(position == 311 - 2 * coordinate_size, "invalid FWU metadata offset")
    mid_offset = offset + position + 2
    require(mid_offset + 108 <= 512, "truncated FWU metadata")
    mid = header[mid_offset:mid_offset + 108]
    require(
        mid[0] == 2
        and struct.unpack_from("<II", mid, 1) == (2056, 8)
        and mid[41] == 190,
        "invalid FWU metadata tags",
    )
    require(folded_checksum(header[42:492]) == mid[88:108], "FWU header checksum mismatch")
    require(mid[9:25] == block_a[4:20], "FWU header/block A identifier mismatch")
    return key, a_offset, b_offset


def decode_fwu(blob: bytes) -> bytes:
    key, a_offset, b_offset = _fwu_layout(blob)
    body = blob[512:a_offset] + blob[a_offset + 1024:b_offset] + blob[b_offset + 512:]
    require(len(body) == len(blob) - 2048, "invalid FWU body layout")
    return rc4(body, key)


def encode_fwu(original: bytes, plain: bytes) -> bytes:
    """An FWU wrapper holding PLAIN, reusing ORIGINAL's header, key and crypto blocks A/B at the same offsets."""
    key, a_offset, b_offset = _fwu_layout(original)
    first, second = a_offset - 512, b_offset - a_offset - 1024
    require(len(plain) >= first + second, "FWU payload too short to hold the crypto blocks")
    body = rc4(plain, key)
    header = bytearray(original[:512])
    struct.pack_into("<I", header, 16, len(plain) + 2048)
    return (bytes(header) + body[:first] + original[a_offset:a_offset + 1024]
            + body[first:first + second] + original[b_offset:b_offset + 512] + body[first + second:])
