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
# D-Bus's machine id lasts one start; Bluetooth pairings are application data.
# The links are relative and have targets, because a rebuild installs through them.
mkdir -p "$TARGET_DIR/var/lib" "$TARGET_DIR/tmp/dbus" "$TARGET_DIR/root/bluetooth"
ln -sfn ../../tmp/dbus "$TARGET_DIR/var/lib/dbus"
ln -sfn ../../root/bluetooth "$TARGET_DIR/var/lib/bluetooth"
