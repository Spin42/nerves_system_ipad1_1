#!/bin/sh
set -e
# The fwup operations script used at runtime (revert, factory reset, validate).
mkdir -p $TARGET_DIR/usr/share/fwup
$HOST_DIR/usr/bin/fwup -c -f $NERVES_DEFCONFIG_DIR/fwup-ops.conf -o $TARGET_DIR/usr/share/fwup/ops.fw
ln -sf ops.fw $TARGET_DIR/usr/share/fwup/revert.fw
cp -rf $NERVES_DEFCONFIG_DIR/fwup_include $BINARIES_DIR
# The initramfs mounts the Wi-Fi firmware from the Nerves disk here.
mkdir -p "$TARGET_DIR/lib/firmware/brcm"
