#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Take the video decoder's firmware out of an iPad 1's own iOS kernel.

    vxd375.py KERNELCACHE OUT

KERNELCACHE is the kernelcache of iOS 5.1.1 (9B206) for the iPad1,1, as in the
IPSW (kernelcache.release.k48) or on the iPad
(/System/Library/Caches/com.apple.kernelcaches/kernelcache). The firmware
belongs to Apple and Imagination: it is for your own iPad, do not pass it on.

OUT has the layout of Intel's msvdx_fw.bin: four little-endian words (version
2, code words, data words, data address), the code, the data.

Decryption uses the openssl program.
"""
import hashlib
import struct
import subprocess
import sys

# The published key of this build:
# https://theapplewiki.com/wiki/Keys:Hoodoo_9B206_(iPad1,1)
IV = "140984858e5c7fe245a43596f5370a0e"
KEY = "fc6733108c9bd4b2179257102f81998089437c2c58cbdb8752fd40a442bd9434"
BUILD = b"BUILD_DXVA_FW1.00.10.0963.02.0011\0"
SHA256 = "a4bd32f0cd70f6e0c2994b09eda6db953d8a87892d8a84cb765019c42e0f0457"
MTX_DATA_BASE = 0x82880000
MTX_RAM = 0x4000


class Error(Exception):
    pass


def decrypt(image):
    offset = 20
    while offset + 12 <= len(image):
        tag, total, length = struct.unpack_from("<4sII", image, offset)
        if tag == b"ATAD":
            data = image[offset + 12:offset + total]
            return subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-K", KEY, "-iv", IV],
                                  input=data[:len(data) & ~15], stdout=subprocess.PIPE,
                                  check=True).stdout[:length]
        if total < 12:
            break
        offset += total
    raise Error("the kernelcache has no DATA tag")


def decompress(data):
    """LZSS with a 4096-byte window that starts as spaces, write position 4078."""
    if data[:8] != b"complzss":
        raise Error("the decrypted kernelcache is not of iOS 5.1.1 (9B206)")
    size, packed = struct.unpack_from(">II", data, 12)
    out = bytearray(b" " * 4078)
    at, end, limit = 0x180, min(0x180 + packed, len(data)), size + 4078
    while at < end and len(out) < limit:
        flags = data[at]
        at += 1
        for _ in range(8):
            if at >= end or len(out) >= limit:
                break
            if flags & 1:
                out.append(data[at])
                at += 1
            else:
                if at + 1 >= end:
                    break
                window = data[at] | (data[at + 1] & 0xF0) << 4
                count = (data[at + 1] & 0x0F) + 3
                at += 2
                distance = (len(out) - window - 1) % 4096 + 1
                start = len(out) - distance
                if start < 0:
                    out += b" " * min(count, -start)
                    count -= min(count, -start)
                    start = 0
                while count > 0:
                    piece = out[start:start + min(count, distance)]
                    out += piece
                    count -= len(piece)
                    start += len(piece)
            flags >>= 1
    if len(out) < limit:
        raise Error("the kernelcache is cut short")
    return bytes(out[4078:limit])


def segments(image):
    if len(image) < 28 or struct.unpack_from("<I", image)[0] != 0xFEEDFACE:
        raise Error("the kernelcache holds no 32-bit Mach-O")
    count, offset = struct.unpack_from("<I", image, 16)[0], 28
    for _ in range(count):
        command, size = struct.unpack_from("<II", image, offset)
        if size < 8:
            raise Error("damaged Mach-O")
        if command == 1:
            address, _, start, length = struct.unpack_from("<4I", image, offset + 24)
            yield address, start, length
        offset += size


def firmware(image):
    """image: a kernelcache as img3, or already decrypted and decompressed."""
    if image[:4] == b"3gmI":
        image = decompress(decrypt(image))
    segs = list(segments(image))

    def to_file(address, length):
        for base, start, size in segs:
            if base <= address and address + length <= base + size:
                return start + address - base
        return None

    build = image.find(BUILD)
    if build < 0:
        raise Error("the kernelcache holds no decoder firmware of the known build")
    address = next((b + build - s for b, s, n in segs if s <= build < s + n), None)
    if address is None:
        raise Error("the decoder firmware's name is outside every segment")

    # The descriptor: build, date, code size, data size, data offset, code, data.
    at = -1
    while True:
        at = image.find(struct.pack("<I", address), at + 1)
        if at < 0:
            raise Error("the decoder firmware's descriptor is missing")
        if at % 4 or at + 28 > len(image):
            continue
        code_size, data_size, data_offset, code, data = struct.unpack_from("<5I", image, at + 8)
        if (code_size | data_size | data_offset) % 4 or not 0 < code_size <= data_offset \
                or not 0 < data_size <= MTX_RAM - data_offset:
            continue
        code, data = to_file(code, code_size), to_file(data, data_size)
        if code is not None and data is not None:
            break

    blob = struct.pack("<4I", 2, code_size // 4, data_size // 4, MTX_DATA_BASE + data_offset) \
        + image[code:code + code_size] + image[data:data + data_size]
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise Error("the decoder firmware is not the expected one")
    return blob


def main(argv):
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    try:
        with open(argv[1], "rb") as f:
            blob = firmware(f.read())
    except Error as error:
        sys.exit("vxd375.py: %s" % error)
    with open(argv[2], "wb") as f:
        f.write(blob)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
