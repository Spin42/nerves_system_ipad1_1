# Design

How Nerves starts and runs on an iPad1,1, and where each piece lives in this
repository. The structure follows `nerves_system_ipad2_1`; the sections below
say where the iPad 1 differs.

## The boot chain

The iPad's boot ROM and iBoot only start software signed by Apple, so Linux
is started from a running, jailbroken iOS 5.1.1 (9B206):

1. **The launcher** (`ios/app`) is a home-screen app. Opening it (at launch,
   or back from the background) runs the root helper once; its button runs
   it again when a start could not be made.
2. **The helper** (`ios/helper`, setuid root) does what a boot loader would:
   it reads the firmware environment on the Nerves disk, decides which slot
   to start, reads that slot's boot image from the disk and checks its
   SHA-256, and writes its payload to `/var/run/nerves-ipad1-payload.bin`.
   It also keeps the firmware region and the serial number on the disk
   up to date (below). It then runs `k48ap-hold`.
3. **k48ap-hold** (`ios/hold`) loads the payload, Apple's iBSS and iBEC
   (from the 5.1.1 IPSW, patched) and a small stub into memory, schedules
   real-time-clock wakes and puts iOS to sleep. On the wake the stub starts
   iBSS, iBSS starts iBEC, and iBEC jumps to the payload at 0x40000000. The
   helper runs it again (up to 5 times, 20 s apart) when it returns early:
   just after iOS's own boot, iOS may be too busy to give it memory.
4. **The payload** starts with a 4 KiB trampoline (`boot/trampoline.S`): it
   turns the MMU and caches off, arms the watchdog, copies the initramfs to
   `INITRD_PHYS` (0x48000000) and jumps to the zImage that follows it, whose
   device tree is appended.
5. **The initramfs** (`initramfs/init`) identifies the flash, starts the
   flash server for the Nerves disk, mounts the active slot's root
   filesystem and hands over to it.
6. **erlinit** starts the Erlang VM, as on any Nerves system.

A restart always goes through Apple's boot ROM, so it returns to iOS: the
kernel cannot reset the A4, so its restart handler sets the watchdog to bite.

Unlike the iPad 2, nothing is copied to the iOS System volume: k48ap-hold
puts the payload in memory itself, so a kernel change costs no extra time.

## The Nerves disk

The LwVM partition named `Nerves` (1 GiB). Linux sees it as `/dev/nbd0`
(served by `k48yaftl`, below) with partitions `nbd0p1` to `nbd0p3`; iOS sees
it as `/dev/rdisk0s1sN`, N found by name in the LwVM table. In 512-byte
blocks, as in `fwup_include/fwup-common.conf`:

| Offset | Size | Contents |
|---|---|---|
| 0 | 1 block | MBR, never rewritten after installation |
| 1 MiB | 128 KiB | firmware environment, in U-Boot's format |
| 1 MiB + 128 KiB | 768 KiB | firmware region (written by the helper) |
| 2 MiB | up to 32 MiB | boot image of slot A (no filesystem) |
| 34 MiB | up to 32 MiB | boot image of slot B |
| 66 MiB | 192 MiB | partition 1: root filesystem A (squashfs) |
| 258 MiB | 192 MiB | partition 2: root filesystem B |
| 450 MiB | 574 MiB | partition 3: application data (ext4, `/root`) |

### A slot's boot image

`boot/make-boot-image.py` builds `boot.img` when the system is built:

- a 512-byte header: `NIPB`, format version 1, payload length (u32 LE),
  SHA-256 of the payload, zeros (the iPad 2's header);
- the payload, at most 8 MiB (k48ap-hold's limit, and iBEC's): the
  trampoline (4096 bytes, its last 16 bytes a little header: `IRD1`, the
  initramfs's offset in the payload, its length, 0), the zImage with the
  device tree appended, padding to 4 KiB, the initramfs (gzip cpio). The
  device tree's `/chosen` `linux,initrd-start` and `-end` are set to
  `INITRD_PHYS` and `INITRD_PHYS + length`.

The helper hands the payload to k48ap-hold unchanged.

### The firmware environment

The variables, as on the iPad 2 except for the board prefix:

| Variable | Meaning |
|---|---|
| `nerves_fw_active` | `a` or `b`: the slot to start |
| `<slot>.nerves_fw_validated` | `1` once that slot's firmware has declared itself good |
| `nerves_fw_booted` | `0` after an upgrade, `1` once the upgraded slot has been started |
| `<slot>.ipad1_boot_block` | where that slot's boot image starts on the disk |
| `nerves_serial_number` | the iPad's serial number, written by the helper |
| `ipad1_deadman` | optional: restart this many seconds after the initramfs starts |
| `ipad_boot_next` | a one-shot request for the iPad bootloader (`bootloader`: stay in iOS once instead of starting Linux, set by `reboot-bootloader`; `poweroff`, and `ok` for a requested restart, which is then not counted as a failed start, set by `ipad1-run`), read and cleared by the helper's `request` command |

The trial and revert rule is the iPad 2's (`ios/lib/slot.c`).

### The firmware region

Apple's firmware for the Wi-Fi, Bluetooth and touch chips and the video decoder
may not be shipped.
The helper copies it from iOS into the region at 1 MiB + 128 KiB, when the region does not already hold the same files:

    offset 0   "NWF1"
           4   u32 LE: number of files (at most 8)
           8   u32 LE: total length of the region's used part
          12   u32 LE: CRC-32 (as the environment's) of bytes 16..used
          16   per file: 32-byte NUL-padded name, u32 LE length, data,
               padding to 4 bytes

with the names Linux expects:

| File | From iOS |
|---|---|
| `brcmfmac4329-sdio.bin`, `brcmfmac4329-sdio.txt` | `/usr/share/firmware/wifi/4329b1/` |
| `BCM4329B1.hcd` | the iPad 1's patchram inside `/usr/sbin/BlueTool` (`ios/lib/bluetool.c`) |
| `z2f13.bin` | `/usr/share/firmware/multitouch/iPad.mtprops` |
| `z2f13-calibration.bin` | this iPad's own, from the I/O Registry (`AppleMultitouchZ2SPI`) |
| `vxd375_fw.bin` | the kernel; `scripts/prepare` takes it out of the IPSW's kernelcache (`ios/bootchain/vxd375.py`) and the package carries it |

Without the last four, Nerves starts without Bluetooth's patch, the
touchscreen or the video decoder. The NVRAM gets a `macaddr=` line when it has none
(the iPad's own Wi-Fi address, from iOS). The initramfs reads the region
from `/dev/nbd0`, checks it, and puts the files in a tmpfs that it mounts
over the new root's `/lib/firmware/brcm` before switch_root;
`/lib/firmware/apple`, where the touchscreen's and the decoder's drivers look,
is a link to it.
The drivers that need these files are modules, loaded once Nerves runs.

## The flash: k48yaftl over NBD

The iPad 1's flash is raw NAND behind Apple's VSVFL, YAFTL and LwVM. The
package `packages/k48-nand` builds `k48nand` (identification, the reader)
and `k48yaftl` (YAFTL writer, garbage collector, NBD server), from
`src/` (ports of Project Cascadia's iPad 2 tools to the A4 and iOS 5.1.1).
The initramfs runs:

    k48nand id
    setsid k48yaftl serve --carry --trim Nerves:rw &   # /dev/nbd0 = the Nerves disk

and the server keeps running after switch_root, in a session of its own,
locked in memory and out of the OOM killer's reach. Every write is
programmed and read back before it is acknowledged; nothing is cached.
With `K48NAND_WRITE=3` a page is programmed on each of the four chip enables
at once, loaded and encrypted by the DMA controller, as iOS does: 0.41 ms a
page. A failure falls back to loads by the CPU, then to fewer chips.
`--trim`: the filesystem's discards unmap pages, which the garbage
collector then does not copy. Discards reach the flash with the context
written at a clean end; `ipad1-pre-run` runs `fstrim` at each start.
`/run/k48nand` (a tmpfs carried into the new root) holds the NAND tools'
bus locks, so no second tool can reset the bus under the server.

The server is a userspace process, so erlinit's final kill at shutdown ends
it: anything not yet written by then is lost. `rootfs_overlay` makes the
shutdown sync and remount the application partition read-only first.

`--carry`: k48ap-hold has iOS write its FTL context set just before the
hand-over, so Linux starts on a set that describes the flash exactly. The
server keeps that set current (new pages in iOS's open user block, iOS's
per-block counts kept) and at the end writes the changed index pages and a
new set, its last page last, so that iOS's next mount is a quick one
(8 s from the kernel's start to launchd instead of 43 s for the full
restore). Anything unexpected turns it off and leaves iOS's restore, as
without it. The iPad1 project's `docs/NAND-QUICKMOUNT.md` has the details.

The kernel needs `CONFIG_BLK_DEV_NBD=y` with `nbd.max_part=4` on the
command line, so that the MBR's partitions appear as `nbd0p1`..`nbd0p3`.
Three consequences of serving the disk this way:

- **The MBR counts in 4 KiB units.** The server gives `/dev/nbd0` the flash
  page as its logical block size, and Linux reads MBR entries in logical
  blocks. `fwup-common.conf` divides the partitions' offsets and sizes by 8
  for the `mbr` only; every `raw_write` stays in 512-byte blocks.
- **The partition table is read again once the server is connected.** The
  driver asks for a scan when the size is set, before the connection, and an
  open in between spends it on a disk that cannot answer yet. The initramfs
  runs `blockdev --rereadpt` once `/sys/block/nbd0/pid` exists.
- **Shutdown.** erlinit has no hook between the VM's exit and its final
  kill, so `erlinit.config` starts the VM through `ipad1-run`, which syncs
  and remounts `/root` read-only once the VM exits, then stops the server
  (its pid in `serve.pid`) and waits for it: writing iOS's context takes
  longer than erlinit's one second between SIGTERM and SIGKILL. erlinit also mounts a
  fresh tmpfs on `/run`; `ipad1-pre-run` bind-mounts the server's working
  directory (the initramfs's `/run/k48nand`) back there, so the bus locks
  stay shared.

## The loader's memory

k48ap-hold needs one free, 64 KiB-aligned, physically contiguous block for
the stub that runs on the wake. It wires a pool of pages and looks for one
in it: 48 MiB first, then 80 and 112 MiB, because a running iOS 5's free
memory is often too fragmented for the smallest.

## The flash check

Before the helper opens any disk, and before the partition tool reads or
writes the partition table, both check that the flash is the one this system
was built and tested for. iOS describes its flash in the IORegistry entry of
class `IOFlashStorageDevice`; `ios/lib/flash_read.c` reads that entry's
properties as `key=value` lines, and `ios/lib/flash_check.c` requires every
line of `ios/lib/flash_profile.h` to be there with exactly that value: raw
NAND (`ppn-device=false`), the Micron chip (`device-readid`), 4 chip enables
on 2 buses (`ce-bitmap` 0x505), 4096 blocks of 256 pages of 4096 + 224
bytes, the metadata, ECC and bad-block table formats, and the vendor type.

On any other flash the launcher says so and stops, the partition tool exits
with status 16, and neither the partition table nor the flash has been read or changed;
`nerves-ipad1-helper flash` prints what iOS reports and the first property
that differs. The flash tools in Linux check the same chip again when they
identify it, before any page is read.

## What is specific to one iPad

As on the iPad 2: the Nerves partition is found by name; the serial number
is read on each iPad. Fixed: the model and iOS build (iPad1,1, 9B206), the
1 GiB partition, the flash geometry (k48nand identifies it and refuses
another), and the USB network addresses (from `dts/k48ap.dts`).

## Apple's files

`scripts/prepare` (or `mix ipad1.prepare`) builds the iOS package on the
user's computer from the iPad1,1 iOS 5.1.1 restore image, fetched from
Apple's download server and checked against Apple's SHA-1.
`ios/bootchain/derive.py` takes iBSS and iBEC out of it, decrypts them with
the published firmware keys of that build, turns off their signature checks
(iBoot32Patcher's byte patches, each checked against the original bytes),
and adds two small hooks of ours (`ios/bootchain/*.S`): iBSS chains to iBEC,
and iBEC jumps to the payload k48ap-hold staged. Every input being pinned,
the derived files are the same for everyone: `ios/bootchain/expected.txt`
lists their sizes and hashes, `derive.py` refuses anything else, and the
helper checks the installed files before each start.

The launcher's iOS programs need Apple's `ld64` linker, so `ios/prebuilt`
holds them built; `scripts/build-ios-programs` rebuilds them byte for byte.

## Provenance

Files derived from [Project Cascadia](https://github.com/rzxvx/Project-Cascadia)'s
`devices/a5` tree (pull request #45), GPL-2.0:

- `packages/k48-nand/src/`: ports of the K93 raw-NAND tools `k93nand`,
  `k93nandw` and `k93yaftl` to the A4's controller and iOS 5.1.1's YAFTL
- `linux/0004-…patch`: the S5L SDIO host driver, with the A4's compatible
  and clock gate added
- `linux/0005-…patch`: the HDQ battery gauge, adapted from the iPad mini's
- `linux/0007-…patch`: brcmfmac's support for Apple's BCM4329 firmware

Taken from `nerves_system_ipad2_1`: the structure of this system, the
firmware layout and its tasks, the launcher's slot logic and environment
code (`ios/lib`), the partition planner, the package writer and the Mix
tasks, adapted to the iPad 1.

Written for this system or for the iPad 1 port: the other kernel patches
(timer, watchdog and restart, I2C, backlight, brcmfmac's association
request, the device tree), the trampoline, k48ap-hold, the initramfs and
the firmware region.

No file in this repository contains Apple's code or firmware. The prepare
step derives Apple's loaders on the user's computer, and the launcher copies
the chips' firmware from the iPad's own iOS.
