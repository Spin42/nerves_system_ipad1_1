#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build initramfs.gz from the finished target directory: BusyBox, the NAND
# tools, the firmware-environment reader and nwf1, the Wi-Fi firmware
# region's reader. Called from post-createfs.sh with Buildroot's environment.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
gcc=$(ls "$HOST_DIR"/bin/*-linux-gnueabihf-gcc | head -n 1)
readelf=$(ls "$HOST_DIR"/bin/*-readelf | head -n 1)
linux=$(ls -d "$BUILD_DIR"/linux-[0-9]* | head -n 1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# A program with the shared libraries it names: from the target, or built
# here (a third argument, the file).
add_program() { # list, path in the initramfs[, file]
    file=${3:-$TARGET_DIR$2}
    [ -x "$file" ] || { echo "$file is missing" >&2; exit 1; }
    echo "file $2 $file 0755 0 0" >> "$1"
    "$readelf" -d "$file" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' >> "$1.libs"
    "$readelf" -l "$file" 2>/dev/null | sed -n 's/.*program interpreter: \/lib\/\(.*\)\]/\1/p' >> "$1.libs"
}
add_libraries() { # list
    seen=""
    while :; do
        todo=$(sort -u "$1.libs" | while read -r lib; do case " $seen " in *" $lib "*) ;; *) echo "$lib";; esac; done)
        [ -n "$todo" ] || break
        for lib in $todo; do
            seen="$seen $lib"
            path=$(find "$TARGET_DIR/lib" "$TARGET_DIR/usr/lib" -maxdepth 1 -name "$lib" | head -n 1)
            [ -n "$path" ] || { echo "library $lib is missing from the target" >&2; exit 1; }
            echo "file /lib/$lib $(readlink -f "$path") 0755 0 0" >> "$1"
            "$readelf" -d "$path" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' >> "$1.libs"
        done
    done
}

# The init scripts may use these BusyBox applets and no other program but
# the ones added below. The build stops if one of them is not enabled in the
# target's BusyBox.
applets="sh cat sleep usleep mount umount kill ip setsid cttyhack sync reboot dmesg ls grep wc head tail mkdir switch_root blockdev"
config=$(ls "$BUILD_DIR"/busybox-*/.config | head -n 1)
for applet in $applets; do
    name=$(echo "$applet" | tr a-z A-Z)
    [ "$name" != SH ] || name=ASH
    grep -q "^CONFIG_$name=y" "$config" || { echo "BusyBox applet $applet is not enabled; see busybox.fragment" >&2; exit 1; }
done

"$gcc" -O2 -Wall -Wextra -o "$work/nwf1" "$here/nwf1.c"

l="$work/list"
: > "$l"; : > "$l.libs"
for d in /bin /sbin /usr /usr/bin /usr/sbin /usr/lib /lib /etc /proc /sys /dev /run /mnt /tmp; do
    echo "dir $d 0755 0 0" >> "$l"
done
echo 'nod /dev/console 0600 0 0 c 5 1' >> "$l"
echo "file /init $here/init 0755 0 0" >> "$l"
echo "file /common.sh $here/common.sh 0644 0 0" >> "$l"
add_program "$l" /bin/busybox
for applet in $applets; do echo "slink /bin/$applet busybox 0777 0 0" >> "$l"; done
add_program "$l" /usr/sbin/k48nand
add_program "$l" /usr/sbin/k48yaftl
add_program "$l" /usr/sbin/fw_printenv
echo "file /etc/fw_env.config $TARGET_DIR/etc/fw_env.config 0644 0 0" >> "$l"
add_program "$l" /usr/sbin/nwf1 "$work/nwf1"
add_libraries "$l"
"$linux/usr/gen_init_cpio" "$l" | gzip -9n > "$BINARIES_DIR/initramfs.gz"
ls -l "$BINARIES_DIR/initramfs.gz"
