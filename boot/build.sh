#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build boot.img, a firmware slot's boot image, from the trampoline and the
# kernel, device tree and initramfs in the images directory. Called from
# post-createfs.sh with Buildroot's environment.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
gcc=$(ls "$HOST_DIR"/bin/*-linux-gnueabihf-gcc | head -n 1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# Linked where iBEC jumps; it uses no floating point and no library.
"$gcc" -march=armv7-a -marm -nostdlib -static -no-pie -Wl,-Ttext=0x40000000 -Wl,--build-id=none \
    -Wl,-z,noexecstack -o "$work/trampoline.elf" "$here/trampoline.S"
"${gcc%gcc}objcopy" -O binary "$work/trampoline.elf" "$work/trampoline.bin"
python3 "$here/make-boot-image.py" "$work/trampoline.bin" "$BINARIES_DIR/zImage" "$BINARIES_DIR/k48ap.dtb" \
    "$BINARIES_DIR/initramfs.gz" "$BINARIES_DIR/boot.img"
