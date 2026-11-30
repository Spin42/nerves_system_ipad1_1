# nerves_system_ipad2_1

> **Experimental, under development.** This writes to the iPad's internal
> flash with a driver that was reverse engineered, on a partition taken from
> the iOS Data volume. It may lose data or leave the iPad needing a restore.
> It is provided as is, without any warranty (see [LICENSE](LICENSE),
> sections 11 and 12), and its authors are not responsible for what you do
> with it or for what happens to your device or data. Back the iPad up first,
> and use one you can afford to restore.

A [Nerves](https://nerves-project.org) system for the first-generation
**Wi-Fi iPad 2, model identifier iPad2,1**. Nerves runs from the iPad's
internal flash, next to iOS, and is started from an icon on the iOS home
screen.

<p align="center">
  <img src="docs/images/launcher-icon.jpg" alt="The Nerves launcher icon on the iOS home screen" width="45%">
  <img src="docs/images/nerves-on-ipad2.jpg" alt="Nerves running on an iPad 2, with the IEx prompt on its screen" width="45%">
</p>
<p align="center"><em>The launcher on the iOS home screen, and Nerves running from the iPad's flash
with IEx on its screen (serial number hidden).</em></p>

## Supported device

| | |
|---|---|
| Model identifier | iPad2,1 (board K93AP): iPad 2, Wi-Fi only |
| Tested on | one MC769E/A (16 GB) |
| Internal flash | the PPN package whose controller firmware is `020076P`; the flash driver refuses any other |
| iOS | 9.3.5 (13G36), **already jailbroken**, with OpenSSH |
| Computer | Linux, with a USB cable to the iPad |

**The iPad must already be jailbroken**, with root SSH access to iOS. How to
jailbreak it is outside the scope of this project.

Other iPad 2 models (iPad2,2, iPad2,3, iPad2,4) are not supported. Even an
iPad2,1 may not work: Apple fitted flash from several manufacturers, and the
flash driver knows only the package of the tested iPad. On any other package
it stops without writing, and the iPad returns to iOS.

## How it works

```
 iOS home screen        Nerves icon
        │
        ▼
 helper (root, on iOS)  reads the Nerves disk: which firmware slot is
        │               active, whether to revert it; puts that slot's
        │               kernel where iBEC loads it
        ▼
 kloader → iBEC         Apple's second-stage loader, patched to boot
        │               that kernel instead of iOS
        ▼
 Linux + initramfs      takes over the flash controller, attaches the
        │               Nerves disk, mounts the slot's root filesystem
        ▼
 Nerves                 your application
```

There is no boot loader on the device other than Apple's: **every restart
returns to iOS**, and Nerves is started again from the icon (or over SSH to
iOS). The kernel is part of the firmware, so a firmware update or revert
changes the kernel too. [docs/DESIGN.md](docs/DESIGN.md) has the details.

## What you need

On the computer: Elixir with the usual
[Nerves prerequisites](https://hexdocs.pm/nerves/installation.html)
(including `fwup`), and `python3`, `openssl`, `curl` and `ssh`.

Two files that this repository may not contain are fetched by the prepare
step, from their original sources, and checked against pinned hashes:

| File | What for | From |
|---|---|---|
| `iPad2,1_8.4.1_12H321_Restore.ipsw` (1.4 GB) | Apple's loader iBEC and the device tree come out of it | Apple's own download server |
| `kloader` | starts iBEC from iOS | a fixed revision of [Legacy-iOS-Kit](https://github.com/LukeZGD/Legacy-iOS-Kit) |

The package that the prepare step builds contains Apple's code and kloader.
**Do not redistribute it**; everyone prepares their own.

## Getting started

The [example](example) directory is a firmware project that uses this
system. In your own project, add the system as a dependency for the
`ipad2_1` target, the same way.

```sh
cd example
export MIX_TARGET=ipad2_1
mix deps.get

# 1. Build the firmware (the first build compiles a kernel and takes a while)
mix firmware

# 2. Prepare the iOS launcher package (downloads the IPSW and kloader once)
mix ipad2.prepare --yes

# 3. Install the launcher and the firmware on the iPad
mix ipad2.install root@IPAD-ADDRESS
```

Step 3 shows the warning at the top of this page and asks you to accept it.
Its first run installs the launcher package, which shrinks the iOS Data
partition by 1 GiB and adds a partition named `Nerves`. iOS only shows a new
partition after a restart, so it asks you to **restart the iPad and run the
same command again**; the second run writes the firmware and checks it by
reading it back. The Data volume is checked before it is shrunk and needs at
least 1.5 GiB free; partitions other than Data are left as they are.

The same steps without Mix, from this repository:

```sh
scripts/prepare --yes
scripts/install --firmware path/to/firmware.fw root@IPAD-ADDRESS
```

Options of `prepare`: `--ipsw FILE` to use an IPSW you already have,
`--from-cascadia DIR` (below). Options of `install`: `--force-firmware` to
start over, `--yes` to accept the warning without being asked, and the
environment variable `IPAD_SSH` to change the `ssh` command
(`IPAD_SSH="ssh -i ~/.ssh/ipad" mix ipad2.install root@…`).

### With Project Cascadia

[Project Cascadia](https://github.com/rzxvx/Project-Cascadia), the Linux port
this work builds on, can prepare the same Apple files. If you already use it
for the iPad 2:

```sh
cd ~/src/Project-Cascadia
./cascadia k93 firmware          # downloads the IPSW and builds the boot chain
cd -
mix ipad2.prepare --from-cascadia ~/src/Project-Cascadia --yes
```

The prepare step then takes Cascadia's patched iBEC, device tree, IPSW and,
if Cascadia has fetched it, kloader, and checks them against the same pinned
hashes; the resulting package is identical. Installing this package replaces
the `/ramdisk` and `/devicetree` that Cascadia's own iPad 2 boot setup puts
on the System volume.

## Use

1. Connect the iPad to the computer by USB.
2. Tap **Nerves**. The screen goes dark, and about half a minute later the
   IEx prompt appears on the iPad's screen. When the firmware brings a new
   kernel, its first start takes about a minute longer, while the helper
   installs that kernel.
3. The iPad is a USB network device. It gives the computer an address, as
   other Nerves USB gadget targets do, and answers as `nerves-XXXX.local`,
   where `XXXX` are the last four characters of its serial number:

   ```sh
   ssh nerves-XXXX.local
   ```

To update the firmware, build it and upload it as usual:

```sh
MIX_TARGET=ipad2_1 mix firmware
mix upload nerves-XXXX.local
```

The upload ends with a restart, which lands in iOS; tap **Nerves** again.
The new firmware gets one trial start. If it does not validate itself (the
example does so once all its applications have started), the next start goes
back to the previous firmware.

Without the screen, start Nerves from the computer:

```sh
ssh root@IPAD-ADDRESS /usr/libexec/nerves-ipad2-helper boot
```

`… helper check` reports what a start would do without doing it.

## When something goes wrong

- **Nerves does not come up.** If the kernel started but could not reach the
  root filesystem, the iPad's screen says why, a root shell is available on
  the USB serial port (`/dev/ttyACM0` on the computer), and the iPad returns
  to iOS by itself after ten minutes.
- **The iPad stays dark.** Hold Home and Power until the Apple logo appears;
  it starts iOS.
- **Start over.** `mix ipad2.install --force-firmware root@IPAD-ADDRESS`
  rewrites the firmware and erases Nerves' application data.
- **A watchdog** restarts the iPad into iOS if the Erlang VM stops
  responding for a minute.

Removing the package (`dpkg -r local.nerves.ipad2`) removes the launcher. It
does **not** give the 1 GiB back to iOS: there is no tool here to remove the
partition and grow Data again. Restoring the iPad with iTunes does.

## What works

| | |
|---|---|
| Internal flash, read and write | yes, on the tested flash package; see [the limits](docs/DESIGN.md#the-flash-driver) |
| A/B firmware slots with their own kernel, trial start, revert | yes |
| USB networking and SSH, `mix upload` | yes |
| Screen console (IEx on the display) | yes |
| Hardware watchdog (`/dev/watchdog0`, used by `nerves_heart`) | yes |
| Serial number | the iPad's own, provided by the launcher |
| Wi-Fi | not yet: the driver is built, but the chip needs Apple's firmware, which is not included |
| Bluetooth, audio, touch, GPU, cameras | untested under Nerves |
| Starting without iOS | no |

## Development

`scripts/test` runs on the computer: the partition planner, the firmware
environment editor, slot selection, the kernel container, the whole
install–upgrade–revert sequence on a disk image made by `fwup`, the package
writer, the derivation of Apple's files (when the IPSW is cached), and, when
ARM emulation is available, the initramfs's own scripts with the hardware
mocked.

The launcher's three small iOS programs need Apple's `ld64` linker to build,
which most computers do not have, so `ios/prebuilt` carries them built from
the sources in `ios/`. The build is reproducible: with
[cctools-port](https://github.com/tpoechtrager/cctools-port) and
[ldid](https://github.com/ProcursusTeam/ldid) set in `local.conf` (see
`local.conf.example`), `scripts/build-ios-programs` rebuilds them byte for
byte, and `scripts/prepare` then uses the fresh build instead. `scripts/test`
fails if `ios/prebuilt` is older than its sources.

| | |
|---|---|
| `nerves_defconfig`, `linux/`, `dts/` | Buildroot configuration, kernel patches and configuration, device tree |
| `packages/k93-nand/` | the flash driver and the steps that take the controller over from iBoot |
| `initramfs/` | the init script that leads to the root filesystem |
| `boot/` | builds a slot's boot image; the trampoline iBEC jumps to |
| `fwup.conf`, `fwup-ops.conf`, `fwup_include/` | disk layout, firmware tasks, runtime operations |
| `rootfs_overlay/` | erlinit configuration and the pre-run script |
| `ios/` | the launcher app, its root helper, the partition tool, the package's scripts, Apple's file derivation |
| `lib/` | the `ipad2.prepare` and `ipad2.install` Mix tasks |
| `scripts/` | `prepare`, `install`, `test`, `build-ios-programs` |
| `example/` | a firmware project that uses this system |

## Licence and credits

GPL-2.0-only; see [LICENSE](LICENSE). The Nerves logo is used under the
Nerves project's trademark guidelines
([ios/assets/LicenseRef-Nerves-Logo.txt](ios/assets/LicenseRef-Nerves-Logo.txt));
this project is not affiliated with or endorsed by the Nerves project or by
Apple.

This work stands on:

- [Project Cascadia](https://github.com/rzxvx/Project-Cascadia), whose Linux
  port to Apple's A5 provides the kernel platform code, the device tree, the
  loader trampoline and the iBEC patch used here
  ([docs/DESIGN.md](docs/DESIGN.md#provenance) lists the files)
- kloader by winocm, distributed by Legacy-iOS-Kit, and iBoot32Patcher by
  iH8sn0w, whose signature patch for this iBEC is reproduced as eight bytes
- the Nerves project
