#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble the iOS package (.deb) from its parts, without dpkg.

    make-package.py VERSION PROGRAMS APPLE OUT.deb

PROGRAMS is a directory with the launcher's iOS programs, k48ap-hold, the
wake stub and the icons (ios/prebuilt, or what scripts/build-ios-programs
wrote); APPLE is the tree ios/bootchain/derive.py wrote. Ownership is root,
timestamps are fixed, so the same inputs give the same package.
"""
import gzip
import io
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MTIME = 1735689600  # fixed, so that the package is reproducible
DIRECTORY = "./usr/local/nerves-ipad1/"
CONTROL = """Package: local.nerves.ipad1
Name: Nerves for iPad 1 (iPad1,1)
Version: {version}
Architecture: iphoneos-arm
Description: Starts a Nerves system from the internal flash of an iPad1,1 (K48AP) on iOS 5.1.1 (9B206). Experimental: installing takes 1 GiB of the flash for Nerves, and the flash driver was reverse engineered. No warranty.
Maintainer: nerves_system_ipad1_1 project
Section: System
Depends: firmware (>= 5.1.1)
"""


def tar_gz(entries):
    """entries: (path, mode, data or None for a directory), in order."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for path, mode, data in entries:
            info = tarfile.TarInfo(path)
            info.mtime, info.mode, info.uid, info.gid = MTIME, mode, 0, 0
            info.uname = info.gname = "root"
            if data is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=MTIME, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def ar(members):
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        out += b"%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name.encode(), MTIME, 0, 0, b"100644", len(data))
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def main(argv):
    if len(argv) != 4:
        sys.stderr.write(__doc__)
        return 2
    version, programs, apple, deb = argv[0], Path(argv[1]), Path(argv[2]), Path(argv[3])
    read = lambda path: path.read_bytes()
    app = "./Applications/Nerves.app/"
    plist = (ROOT / "ios/app/Info.plist").read_text().replace("<string>0.1.0</string>", "<string>%s</string>" % version)
    files = [
        ("./", 0o755, None),
        ("./Applications/", 0o755, None),
        (app, 0o755, None),
        (app + "Nerves", 0o755, read(programs / "Nerves")),
        (app + "Info.plist", 0o644, plist.encode()),
        (app + "Icon-72.png", 0o644, read(programs / "Icon-72.png")),
        (app + "logo.png", 0o644, read(programs / "logo.png")),
        (app + "LicenseRef-Nerves-Logo.txt", 0o644, read(ROOT / "ios/assets/LicenseRef-Nerves-Logo.txt")),
        (app + "COPYING", 0o644, read(ROOT / "LICENSE")),
        ("./usr/", 0o755, None),
        ("./usr/libexec/", 0o755, None),
        ("./usr/libexec/nerves-ipad1-helper", 0o4755, read(programs / "nerves-ipad1-helper")),
        ("./usr/local/", 0o755, None),
        (DIRECTORY, 0o755, None),
        (DIRECTORY + "ibec.bin", 0o644, read(apple / "usr/local/nerves-ipad1/ibec.bin")),
        (DIRECTORY + "ibss.bin", 0o644, read(apple / "usr/local/nerves-ipad1/ibss.bin")),
        (DIRECTORY + "k48ap-hold", 0o755, read(programs / "k48ap-hold")),
        (DIRECTORY + "nerves-partition", 0o755, read(programs / "nerves-partition")),
        (DIRECTORY + "stub.bin", 0o644, read(programs / "stub.bin")),
        (DIRECTORY + "vxd375_fw.bin", 0o644, read(apple / "usr/local/nerves-ipad1/vxd375_fw.bin")),
    ]
    control = [("./", 0o755, None), ("./control", 0o644, CONTROL.format(version=version).encode())]
    for script in ("preinst", "postinst", "postrm"):
        control.append(("./" + script, 0o755, read(ROOT / "ios/debian" / script)))
    deb.parent.mkdir(parents=True, exist_ok=True)
    deb.write_bytes(ar([("debian-binary", b"2.0\n"), ("control.tar.gz", tar_gz(control)),
                        ("data.tar.gz", tar_gz(files))]))
    print("package: %s" % deb)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
