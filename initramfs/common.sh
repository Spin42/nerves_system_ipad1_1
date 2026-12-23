# SPDX-License-Identifier: GPL-2.0-only
# Functions of the initramfs init script. Sourced, not run.
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
disk=/dev/nbd0
# The NAND tools' state and bus locks, and the flash server's log.
nand_dir=/run/k48nand

# To the screen, and to the kernel log as an error so that it also reaches
# the UART of the 30-pin connector.
say() {
    echo "nerves-ipad1: $*" > /dev/console
    echo "<3>nerves-ipad1: $*" > /dev/kmsg
}

# The host starts sending as soon as the gadget enumerates, and the
# gadget's receive side stalls for good when usb0 is still down then. The
# kernel's built-in gadget has usb0 before this script starts; the loop is
# a bounded wait in case it does not.
usb0_up() {
    n=0; while [ ! -d /sys/class/net/usb0 ] && [ "$n" -lt 20000 ]; do n=$((n + 1)); done
    ip link set usb0 up 2>/dev/null
}

# Unread data on the gadget's serial function stalls its network function,
# so something always reads the port. The kernel hangs the port up whenever
# the host enumerates, hence the loop.
drain_serial() {
    setsid sh -c 'while :; do cat /dev/ttyGS0 > /dev/null 2>&1; sleep 1; done' &
    drain=$!
}
# The loop and the cat it is waiting for: setsid made them one process group.
stop_drain() {
    [ -z "${drain:-}" ] || kill -- "-$drain" 2>/dev/null
    drain=
}

# Hands the port to the root filesystem. One reader that is never stopped
# bridges the time until the root filesystem's own drain starts: a single
# process keeps running after switch_root frees the initramfs, where the
# loop would no longer find its programs. It is started before the loop
# stops, so the port is never left unread.
hand_over_serial() {
    cat /dev/ttyGS0 > /dev/null 2>&1 &
    stop_drain
}

# Nothing else can be done: a root shell on the USB serial port (the host's
# /dev/ttyACM0), restarted when it exits. The reason is kept in /run/reason.
# The iPad returns to iOS by itself after ten minutes, at once with
# "reboot -f", and never while /run/stay exists.
recovery() {
    say "$*"
    echo "$*" > /run/reason
    say 'Recovery shell on the USB serial port; back to iOS in 10 minutes.'
    stop_drain
    ( sleep 600; [ -e /run/stay ] || reboot -f ) &
    while :; do
        setsid cttyhack sh < /dev/ttyGS0 > /dev/ttyGS0 2>&1
        sleep 1
    done
}

early_mounts() {
    mount -t proc proc /proc
    mount -t sysfs sysfs /sys
    mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
    mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
    mkdir -p "$nand_dir"
}

wait_for() { # path, tenths of a second
    tries=0
    while [ ! -e "$1" ] && [ "$tries" -lt "$2" ]; do tries=$((tries + 1)); usleep 100000; done
    [ -e "$1" ]
}

# The flash server, k48yaftl, makes the Nerves partition /dev/nbd0. Every
# page the root filesystem reads goes through it, so it outlives this
# script: switch_root leaves it running (its pages are locked in memory), in
# a session of its own, out of the OOM killer's reach. Its working
# directory is the NAND tools' directory, through which the root
# filesystem's pre-run script finds that directory again; its pid is in
# serve.pid there, for the shutdown (ipad1-run). --carry: it keeps iOS's
# FTL context current, so that iOS's next mount is a quick one.
# K48NAND_DMA: reads through the DMA controller and its AES engine, in the
# memory the device tree keeps for them; without that memory, or at the first
# error, the server reads with the CPU.
# K48NAND_WRITE=3: programs on all four chip enables at once, their pages
# loaded and encrypted by the same engine. --trim: what the filesystem has
# deleted is no longer copied by the garbage collector.
start_flash_server() {
    (
        echo -1000 > /proc/self/oom_score_adj
        cd "$nand_dir" || exit 1
        K48NAND_DMA=1 K48NAND_WRITE=3 exec setsid k48yaftl serve --carry --trim Nerves:rw
    ) < /dev/null > "$nand_dir/serve.log" 2>&1 &
    server=$!
    echo "$server" > "$nand_dir/serve.pid"
}

# Until the server has attached the disk: its size is set then. 0 when it
# has, 1 when the server ended or a minute passed.
wait_for_disk() {
    n=0
    until [ "$(cat /sys/block/nbd0/size 2>/dev/null)" -gt 0 ] 2>/dev/null; do
        n=$((n + 1))
        [ "$n" -le 600 ] && kill -0 "$server" 2>/dev/null || return 1
        usleep 100000
    done
}

# The server's log, to the kernel log.
log_server() {
    while read -r line; do echo "<4>$line" > /dev/kmsg; done < "$nand_dir/serve.log"
}
