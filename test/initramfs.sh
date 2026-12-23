#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run the initramfs's own init script and programs on this computer, in a
# user and PID namespace chroot under ARM emulation, with the hardware
# replaced by mocks: the NAND tools, the firmware environment and the
# mounts. /dev/nbd0 is a file holding a Wi-Fi firmware region, which the
# initramfs's own nwf1 reads.
#
#   test/initramfs.sh IMAGES-DIRECTORY
set -eu
image=$(CDPATH= cd -- "$1" && pwd)/initramfs.gz
[ -s "$image" ] || { echo "no $image" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A disk whose Wi-Fi firmware region holds two files (good), none (empty),
# or two with a broken CRC (bad).
disk() { # kind, file
    python3 -I - "$1" "$2" <<'PY'
import struct, sys, zlib
kind, path = sys.argv[1:]
files = [(b"brcmfmac4329-sdio.bin", b"firmware" * 100), (b"brcmfmac4329-sdio.txt", b"macaddr=00:11:22:33:44:55\n")]
body = b"".join(n.ljust(32, b"\0") + struct.pack("<I", len(d)) + d + bytes(-len(d) % 4) for n, d in files)
region = b"NWF1" + struct.pack("<III", len(files), 16 + len(body), zlib.crc32(body)) + body
if kind == "bad":
    region = region[:40] + bytes([region[40] ^ 1]) + region[41:]
disk = bytearray(2 << 20)
if kind != "empty":
    disk[0x120000:0x120000 + len(region)] = region
open(path, "wb").write(disk)
PY
}

run() { # name, active slot, region kind, server (rw, ro, dead), k48nand id (ok, bad)
    r="$work/$1"
    mkdir "$r"
    (cd "$r" && zcat "$image" | cpio -id --quiet --no-absolute-filenames 2>/dev/null) || true  # the console node needs root
    mkdir -p "$r/tmp" "$r/sys/class/net/usb0" "$r/sys/block/nbd0" "$r/mnt/sbin" "$r/mnt/lib/firmware/brcm"
    : > "$r/tmp/result"; : > "$r/tmp/mounts"
    : > "$r/dev/console"; : > "$r/dev/kmsg"; : > "$r/dev/ttyGS0"
    disk "$3" "$r/dev/nbd0"
    echo "$4" > "$r/tmp/server"
    echo "$5" > "$r/tmp/nand"
    mock() { printf '#!/bin/sh\n%s\n' "$3" > "$r$1/$2"; chmod 755 "$r$1/$2"; }
    mock /sbin usleep 'exit 0'
    mock /sbin ip 'echo "ip $*" >> /tmp/mounts'
    mock /sbin umount 'echo "umount $*" >> /tmp/mounts'
    mock /sbin reboot 'echo reboot >> /tmp/result'
    mock /sbin mount 'echo "mount $*" >> /tmp/mounts'
    mock /sbin switch_root 'echo "switch_root $*" >> /tmp/result'
    mock /sbin cttyhack 'echo "recovery: $(cat /run/reason)" >> /tmp/result; exec sleep 60'
    mock /usr/sbin fw_printenv "case \"\$2\" in nerves_fw_active) [ -n \"$2\" ] && echo \"$2\" ;; *) exit 1 ;; esac"
    mock /usr/sbin k48nand '[ "$(cat /tmp/nand)" = ok ] || { echo "no NAND"; exit 1; }; echo "k48nand $*" >> /tmp/mounts'
    mock /usr/sbin k48yaftl 'echo "k48yaftl $* in $(pwd)" >> /tmp/mounts
case "$(cat /tmp/server)" in dead) exit 1 ;; ro) mode=read-only ;; *) mode=read-write ;; esac
: > /dev/nbd0p1; : > /dev/nbd0p2; : > /dev/nbd0p3
echo 2097152 > /sys/block/nbd0/size
echo "k48yaftl: /dev/nbd0 = Nerves, 1024 MB, $mode" >&2
exec sleep 60'
    # The root filesystem's init, which init checks for being executable.
    : > "$r/mnt/sbin/init"; chmod 755 "$r/mnt/sbin/init"
    # init ends in switch_root or in the recovery shell; the namespace and
    # everything left running in it end with unshare.
    unshare -r -p -f --kill-child=SIGKILL chroot "$r" /init > "$r/tmp/output" 2>&1 &
    pid=$!
    n=0
    while [ ! -s "$r/tmp/result" ] && [ "$n" -lt 300 ]; do n=$((n + 1)); sleep 0.1; done
    sleep 0.5
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}
fail() { # name, message
    echo "initramfs test $1: $2" >&2
    cat "$work/$1/tmp/result" "$work/$1/tmp/mounts" "$work/$1/dev/console" "$work/$1/tmp/output" 2>/dev/null | head -30 >&2
    exit 1
}
expect() { # name, pattern in result
    grep -q "$2" "$work/$1/tmp/result" || fail "$1" "expected '$2'"
}
mounted() { # name, pattern in the mocked commands' log
    grep -q "$2" "$work/$1/tmp/mounts" || fail "$1" "expected '$2' among the mounts and commands"
}
said() { # name, pattern on the console
    grep -q "$2" "$work/$1/dev/console" || fail "$1" "expected '$2' on the console"
}

run slot-a a good rw ok
expect slot-a 'switch_root -c /dev/console /mnt /sbin/init'
mounted slot-a 'ip link set usb0 up'
mounted slot-a 'k48nand id'
mounted slot-a 'k48yaftl serve --carry --trim Nerves:rw in /run/k48nand'
mounted slot-a 'squashfs -o ro /dev/nbd0p1 /mnt'
mounted slot-a 'tmpfs .* /mnt/lib/firmware/brcm'
mounted slot-a 'mount -o move /run /mnt/run'
mounted slot-a 'mount -o move /dev /mnt/dev'
cmp -s "$work/slot-a/mnt/lib/firmware/brcm/brcmfmac4329-sdio.txt" - <<'EOF' || fail slot-a 'the NVRAM was not extracted'
macaddr=00:11:22:33:44:55
EOF
[ "$(wc -c < "$work/slot-a/mnt/lib/firmware/brcm/brcmfmac4329-sdio.bin")" = 800 ] || fail slot-a 'the firmware was not extracted'
grep -q 'nbd0 = Nerves' "$work/slot-a/dev/kmsg" || fail slot-a "the server's log is not in the kernel log"

run slot-b b good rw ok
expect slot-b 'switch_root -c /dev/console /mnt /sbin/init'
mounted slot-b 'squashfs -o ro /dev/nbd0p2 /mnt'

run empty a empty rw ok
expect empty 'switch_root -c /dev/console /mnt /sbin/init'
said empty 'No Wi-Fi firmware: the Wi-Fi firmware region is empty'
mounted empty 'umount /mnt/lib/firmware/brcm'

run bad-crc a bad rw ok
expect bad-crc 'switch_root -c /dev/console /mnt /sbin/init'
said bad-crc 'fails its CRC'
[ ! -e "$work/bad-crc/mnt/lib/firmware/brcm/brcmfmac4329-sdio.bin" ] || fail bad-crc 'a file was extracted'

run read-only a good ro ok
expect read-only 'switch_root -c /dev/console /mnt /sbin/init'
said read-only 'read-only this time'

run no-slot "" good rw ok
expect no-slot 'recovery: The firmware environment names no active slot'

run no-server a good dead ok
expect no-server 'recovery: The flash server did not attach the Nerves disk'

run no-nand a good rw bad
expect no-nand 'recovery: The flash did not identify'
echo "initramfs: flash server start, slot selection, Wi-Fi firmware and recovery work under emulation"
