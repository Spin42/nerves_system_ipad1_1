#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive the Apple-side files of the iOS package.

    derive.py IPSW HOOKS OUT

From the iPad1,1 iOS 5.1.1 (9B206) restore image, writes under OUT the
files listed in expected.txt, at their install paths, and checks each one
against that list:

  ibss.bin  Apple's iBSS, decrypted with the published key of this build,
            its signature checks turned off, and its DFU loop replaced by
            ibss-chain.S: it starts the iBEC that ios/hold/stub.S put at
            0x41000000
  ibec.bin  Apple's iBEC, decrypted, its signature checks turned off and
            "go" pointed at 0x40000000; its auto-boot command runs
            ibec-autoboot.S, which starts the payload, and its RAM clear
            is gone so that the staged payload survives

and the video decoder's firmware, vxd375_fw.bin (vxd375.py), which has its
own checksum.

HOOKS is the directory with ibss-chain.bin and ibec-autoboot.bin, the two
hooks assembled by scripts/build-ios-programs (ios/prebuilt).

Decryption uses the openssl program.
"""
import hashlib
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import vxd375

HERE = Path(__file__).resolve().parent

# The published firmware keys of iOS 5.1.1 (9B206) for the iPad1,1:
# https://theapplewiki.com/wiki/Keys:Hoodoo_9B206_(iPad1,1)
KEYS = {
    "iBSS.k48ap.RELEASE.dfu": ("9c69f81db931108e8efc268de3f5d94d",
                               "92f1cc2ca8362740734d69386fa6dde5582e18786777e1f9772d5dd364d873fb"),
    "iBEC.k48ap.RELEASE.dfu": ("bde7b0d5cf7861479d81eb23f99d2e9e",
                               "1ba1f38e6a5b4841c1716c11acae9ee0fb471e50362a3b0dd8d98019f174a2f2"),
}
PLAIN_SHA256 = {
    "iBSS.k48ap.RELEASE.dfu": "f05e43b7219a4ad60af147b0fedc6172e7e74a22ff29bd2be4cf1511a9b0ee4b",
    "iBEC.k48ap.RELEASE.dfu": "7d41bc1645d38d69b5afdb267560ced503fd468afea0204e49780f04f89d272d",
}
# What iBoot32Patcher writes into these exact images: (offset, original,
# replacement). iBSS: the signature check reports success. iBEC: the same,
# and "go" jumps to 0x40000000, plus its boot-args and debug patches.
PATCHES = {
    "iBSS.k48ap.RELEASE.dfu": [(0x613C, "fff794fc", "00201860")],
    "iBEC.k48ap.RELEASE.dfu": [
        (0x10E20, "fff750fb", "00201860"),
        (0x120FA, "964900", "954901"),
        (0x13C32,
         "0021002818bf4ff0ff3130d1002174b348f2120104aa2846fff739ff4ff0ff3128bb059c4ff0ff31142c20d100f0a7fa8de8"
         "03001ead684608212a4603f0dffeddf810801422284641460ff05afd002168b113aa404621462923fff7befc1ea8142108aa"
         "2923fff7b8fc4ff0ff313068339a904206d1",
         "4ff000004ff00001" + "00bf" * 55),
        (0x27143, "72643d", "2d7600"),
        (0x2A4E8, "410ff05f", "00000040"),
    ],
}
PATCHED_SHA256 = {
    "iBSS.k48ap.RELEASE.dfu": "8dbab9606ae938664c9b3de9659c63727b615211d072c6ffb73ca7019157a2c8",
    "iBEC.k48ap.RELEASE.dfu": "01d703e15d8c8732f07b09e7756ec0eb424921e10f0ac7bec9d5f1410440a794",
}
DIRECTORY = "usr/local/nerves-ipad1"


def fail(message):
    sys.exit("derive.py: " + message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def member(archive, name):
    names = [n for n in archive.namelist() if Path(n).name == name]
    if len(names) != 1:
        fail("the IPSW does not hold exactly one %s: is it the iPad1,1 5.1.1 image?" % name)
    return archive.read(names[0])


def decrypt(image, name):
    if image[:4] != b"3gmI":
        fail(name + " is not an img3 image")
    offset = 20
    while offset + 12 <= len(image):
        tag, total, length = struct.unpack_from("<4sII", image, offset)
        if tag == b"ATAD":
            iv, key = KEYS[name]
            return subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-nopad", "-K", key, "-iv", iv],
                                  input=image[offset + 12:offset + total], stdout=subprocess.PIPE,
                                  check=True).stdout[:length]
        if total < 12:
            break
        offset += total
    fail(name + " has no DATA tag")


def patched(archive, name):
    image = bytearray(decrypt(member(archive, name), name))
    if sha256(image) != PLAIN_SHA256[name]:
        fail("%s is not the expected 9B206 image" % name)
    for offset, old, new in PATCHES[name]:
        old, new = bytes.fromhex(old), bytes.fromhex(new)
        if len(old) != len(new) or image[offset:offset + len(old)] != old:
            fail("%s: unexpected bytes at %#x" % (name, offset))
        image[offset:offset + len(new)] = new
    if sha256(image) != PATCHED_SHA256[name]:
        fail("the signature-patched %s is not the expected image" % name)
    return image


def chain_ibss(d, hook):
    """iBSS starts the iBEC in RAM instead of waiting for one over USB."""
    if d[0x200:0x200 + 14] != b"iBSS for k48ap" or d[0x280:0x280 + 16] != b"iBoot-1219.62.15":
        fail("not the k48ap iBSS of iBoot-1219.62.15")
    # ldr r0, ="iBSS ready, asking for DFU..."; bl print; bl ... (the DFU loop)
    if d[0x8EE:0x8EE + 6] != bytes.fromhex("2a480af03cff"):
        fail("iBSS's DFU loop is not where expected")
    if len(hook) > 0x980 - 0x8F0:
        fail("the iBSS hook runs into the literal pool at 0x84000994")
    d[0x8EE:0x8F0] = bytes.fromhex("00bf")  # nop
    d[0x8F0:0x8F0 + len(hook)] = hook
    return bytes(d)


def autoboot_ibec(d, hook):
    """iBEC's single boot command, renamed "fsboot", runs the hook.

    iOS sets auto-boot=true and leaves boot-command at iBEC's default,
    "fsboot", which iBEC would reject. The hook takes the place of the
    bgcolor, setpicture and go commands (0x5ff00eb4-0x5ff00fab)."""
    base = 0x5FF00000
    if d[0x200:0x200 + 14] != b"iBEC for k48ap" or d[0x280:0x280 + 16] != b"iBoot-1219.62.15":
        fail("not the k48ap iBEC of iBoot-1219.62.15")
    table, upgrade, fsboot, handler = 0x5FF2C030, 0x5FF23F48, 0x5FF240D0, 0x5FF0114D
    if struct.unpack_from("<II", d, table - base) != (upgrade, handler) or \
            struct.unpack_from("<I", d, table - base + 8)[0] != 0:
        fail("unexpected boot-command table in iBEC")
    if d[fsboot - base:fsboot - base + 7] != b"fsboot\0":
        fail("no \"fsboot\" string where expected in iBEC")
    hook_at, next_function = 0x5FF00EB4, 0x5FF00FAC
    if d[hook_at - base:hook_at - base + 2] != bytes.fromhex("80b5") or \
            d[next_function - base:next_function - base + 2] != bytes.fromhex("90b5"):
        fail("iBEC's bgcolor command is not where expected")
    if len(hook) > next_function - hook_at:
        fail("the iBEC hook is %d bytes, longer than the room for it" % len(hook))
    struct.pack_into("<II", d, table - base, fsboot, hook_at | 1)
    d[hook_at - base:hook_at - base + len(hook)] = hook
    # iBEC's main task clears RAM before adding its heap (0x5ff15d90, called
    # with 1): bzero(0x40000000, 64 MiB), then bzero(0x44000000, size - 80 MiB).
    # The payload staged at 0x40000000 has to survive: both calls go.
    for at in (0x5FF15DD8, 0x5FF15E00):
        if d[at - base:at - base + 4] not in (bytes.fromhex("0df0d6eb"), bytes.fromhex("0df0c2eb")):
            fail("unexpected call at %#x in iBEC" % at)
        d[at - base:at - base + 4] = bytes.fromhex("00bf00bf")  # nop; nop
    return bytes(d)


def main(argv):
    if len(argv) != 3:
        sys.stderr.write(__doc__)
        return 2
    ipsw, hooks, out = Path(argv[0]), Path(argv[1]), Path(argv[2])
    with zipfile.ZipFile(ipsw) as archive:
        ibss = patched(archive, "iBSS.k48ap.RELEASE.dfu")
        ibec = patched(archive, "iBEC.k48ap.RELEASE.dfu")
        try:
            decoder = vxd375.firmware(member(archive, "kernelcache.release.k48"))
        except vxd375.Error as error:
            fail(str(error))
    files = {
        "/%s/ibss.bin" % DIRECTORY: chain_ibss(ibss, (hooks / "ibss-chain.bin").read_bytes()),
        "/%s/ibec.bin" % DIRECTORY: autoboot_ibec(ibec, (hooks / "ibec-autoboot.bin").read_bytes()),
    }
    expected = {}
    for line in (HERE / "expected.txt").read_text().splitlines():
        if line and not line.startswith("#"):
            path, size, digest = line.split()
            expected[path] = (int(size), digest)
    if set(expected) != set(files):
        fail("expected.txt does not list the files derived here")
    for path, data in files.items():
        if (len(data), sha256(data)) != expected[path]:
            fail("%s is not the expected file (%d bytes, %s): the IPSW or the hooks differ"
                 % (path, len(data), sha256(data)))
        target = out / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (out / DIRECTORY / "vxd375_fw.bin").write_bytes(decoder)
    print("Apple files derived and checked: %s" % ", ".join(sorted(Path(p).name for p in files)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
