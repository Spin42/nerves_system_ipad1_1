#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build a firmware slot's boot image.

    make-boot-image.py TRAMPOLINE.bin ZIMAGE DTB INITRAMFS OUT

The image is what the helper on iOS reads from the slot and hands to
k48ap-hold unchanged:

  header   512 bytes: "NIPB", format version 1, payload length (u32 LE),
           SHA-256 of the payload, zeros
  payload  loaded at 0x40000000, at most 8 MiB: the trampoline (4096 bytes),
           the zImage with the device tree appended, padding to 4 KiB, the
           initramfs

The trampoline's last 16 bytes are its header for the initramfs: "IRD1",
the initramfs's offset in the payload, its length, 0. The trampoline copies
the initramfs to INITRD_PHYS; the device tree's linux,initrd-start and -end
are set to match.
"""
import hashlib
import struct
import sys

TRAMPOLINE_SIZE = 4096
IRD1_OFF = TRAMPOLINE_SIZE - 16
INITRD_PHYS = 0x48000000
PAYLOAD_MAX = 8 << 20
IMAGE_HEADER = 512
FDT_BEGIN_NODE, FDT_END_NODE, FDT_PROP, FDT_NOP, FDT_END = 1, 2, 3, 4, 9


def fail(message):
    sys.exit("make-boot-image.py: " + message)


def set_initrd(dtb, start, end):
    magic, _, off_struct, off_strings = struct.unpack_from(">IIII", dtb, 0)
    if magic != 0xD00DFEED:
        fail("not a device tree blob")
    p, path, found = off_struct, [], {}
    while True:
        (token,) = struct.unpack_from(">I", dtb, p)
        p += 4
        if token == FDT_BEGIN_NODE:
            e = dtb.index(b"\0", p)
            path.append(dtb[p:e].decode())
            p = (e + 4) & ~3
        elif token == FDT_END_NODE:
            path.pop()
        elif token == FDT_PROP:
            length, nameoff = struct.unpack_from(">II", dtb, p)
            p += 8
            e = dtb.index(b"\0", off_strings + nameoff)
            name = dtb[off_strings + nameoff:e].decode()
            if path == ["", "chosen"] and name in ("linux,initrd-start", "linux,initrd-end"):
                if length != 4:
                    fail(name + " is not one cell")
                found[name] = p
            p = (p + length + 3) & ~3
        elif token == FDT_END:
            break
        elif token != FDT_NOP:
            fail("unexpected device tree token")
    if len(found) != 2:
        fail("the device tree has no /chosen linux,initrd-start and -end")
    struct.pack_into(">I", dtb, found["linux,initrd-start"], start)
    struct.pack_into(">I", dtb, found["linux,initrd-end"], end)


def payload(trampoline, kernel, dtb, initrd):
    if len(trampoline) != TRAMPOLINE_SIZE:
        fail("the trampoline is %d bytes, not %d" % (len(trampoline), TRAMPOLINE_SIZE))
    if trampoline[IRD1_OFF:] != b"IRD1" + bytes(12):
        fail("the trampoline does not end with an empty IRD1 header")
    if not initrd:
        fail("the initramfs is empty")
    dtb = bytearray(dtb)
    set_initrd(dtb, INITRD_PHYS, INITRD_PHYS + len(initrd))
    out = bytearray(trampoline) + kernel + dtb
    out += bytearray(-len(out) % 4096)
    struct.pack_into("<4sIII", out, IRD1_OFF, b"IRD1", len(out), len(initrd), 0)
    out += initrd
    if len(out) > PAYLOAD_MAX:
        fail("the payload is %d bytes, more than the %d that k48ap-hold and iBEC take"
             % (len(out), PAYLOAD_MAX))
    return bytes(out)


def main(argv):
    if len(argv) != 5:
        sys.stderr.write(__doc__)
        return 2
    trampoline, kernel, dtb, initrd = (open(path, "rb").read() for path in argv[:4])
    data = payload(trampoline, kernel, dtb, initrd)
    header = struct.pack("<4sII", b"NIPB", 1, len(data)) + hashlib.sha256(data).digest()
    with open(argv[4], "wb") as f:
        f.write(header + bytes(IMAGE_HEADER - len(header)) + data)
    print("boot image: zImage %d KiB, initramfs %d KiB, payload %d KiB of %d" % (
        len(kernel) >> 10, len(initrd) >> 10, len(data) >> 10, PAYLOAD_MAX >> 10))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
