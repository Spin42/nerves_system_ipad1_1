#!/bin/sh
set -e
# The fwup operations script used at runtime (revert, factory reset, validate).
mkdir -p $TARGET_DIR/usr/share/fwup
$HOST_DIR/usr/bin/fwup -c -f $NERVES_DEFCONFIG_DIR/fwup-ops.conf -o $TARGET_DIR/usr/share/fwup/ops.fw
ln -sf ops.fw $TARGET_DIR/usr/share/fwup/revert.fw
cp -rf $NERVES_DEFCONFIG_DIR/fwup_include $BINARIES_DIR
# The initramfs mounts the firmware from the Nerves disk here; the touchscreen's
# driver looks for its own under apple.
mkdir -p "$TARGET_DIR/lib/firmware/brcm"
ln -sfn brcm "$TARGET_DIR/lib/firmware/apple"
