# nerves_system_ipad1_1

> **Experimental, under development.** This writes to the iPad's internal
> flash through Apple's own flash translation layer, with tools that were
> reverse engineered, on a partition taken from the iOS Data volume. It may
> lose data or leave the iPad needing a restore. It is provided as is,
> without any warranty (see [LICENSE](LICENSE), sections 11 and 12), and its
> authors are not responsible for what you do with it or for what happens to
> your device or data. Back the iPad up first, and use one you can afford to
> restore.

A [Nerves](https://nerves-project.org) system for the **first-generation
iPad, model identifier iPad1,1**. Nerves runs from the iPad's internal flash,
next to iOS, and is started from an icon on the iOS home screen.

<p align="center">
  <img src="docs/images/launcher-icon.jpg" alt="The Nerves launcher icon on the iOS 5 home screen" width="45%">
  <img src="docs/images/nerves-on-ipad1.jpg" alt="Nerves running on an iPad 1, with the IEx prompt on its screen" width="45%">
</p>
<p align="center"><em>The launcher on the iOS home screen, and Nerves running from the iPad's flash
with IEx on its screen (serial number hidden).</em></p>

## Supported device

| | |
|---|---|
| Model identifier | iPad1,1 (board K48AP, Apple A4) |
| Tested on | two 16 GB iPads |
| Internal flash | raw Micron NAND `2c 68 04 46`, 4 chip enables of 4096 blocks; checked from iOS before the partition table or the flash is touched, any other is refused |
| iOS | 5.1.1 (9B206), **already jailbroken**, with OpenSSH, `openssl` and `dpkg` |
| Computer | Linux, with a USB cable to the iPad |

**The iPad must already be jailbroken**, with root SSH access to iOS. How to
jailbreak it is outside the scope of this project.

## How it works

```
 iOS home screen        Nerves icon
        │
        ▼
 helper (root, on iOS)  reads the Nerves disk: which firmware slot is
        │               active, whether to revert it; reads that slot's
        │               boot image and checks it
        ▼
 k48ap-hold             puts iOS to sleep; on the wake, Apple's iBSS and
        │               iBEC (patched) start the boot image from memory
        ▼
 Linux + initramfs      identifies the flash, serves the Nerves disk with
        │               k48yaftl, mounts the slot's root filesystem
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

The prepare step fetches the iPad1,1 iOS 5.1.1 restore image
(`iPad1,1_5.1.1_9B206_Restore.ipsw`) from Apple's download server, checks it
against Apple's SHA-1, and derives Apple's loaders iBSS and iBEC from it with
the published firmware keys of that build, and the video decoder's firmware
from its kernel. The package it builds contains Apple's code. **Do not
redistribute it**; everyone prepares their own.

## Getting started

The [example](example) directory is a firmware project that uses this
system. In your own project, add the system as a dependency for the
`ipad1_1` target, the same way.

```sh
cd example
export MIX_TARGET=ipad1_1
mix deps.get

# 1. Build the firmware (the first build compiles a kernel and takes a while)
mix firmware

# 2. Prepare the iOS launcher package (downloads the IPSW once)
mix ipad1.prepare --yes

# 3. Install the launcher and the firmware on the iPad
mix ipad1.install root@IPAD-ADDRESS
```

Step 3 shows the warning at the top of this page and asks you to accept it.
Its first run installs the launcher package and prepares the "Nerves"
partition: a 1 GiB partition named "Linux" is renamed, or else the iOS Data
partition is shrunk by 1 GiB and "Nerves" is added. iOS only shows the change
after a restart, so it asks you to **restart the iPad and run the same
command again**; the second run writes the firmware and checks it by reading
it back.

The same steps without Mix, from this repository:

```sh
scripts/prepare --yes
scripts/install --firmware path/to/firmware.fw root@IPAD-ADDRESS
```

This part reaches iOS over the network, so iOS must be on your Wi-Fi: `IPAD-ADDRESS` is under
Settings, Wi-Fi, the arrow next to the network's name. Tap the icon once to check that Nerves
starts before going further.

### Start Nerves at power-on

As installed here, Nerves is started by hand from its icon. To start it at every power-on, with
iOS reduced to a boot loader, install
[ipad-bootloader](https://github.com/mlainez/ipad-bootloader#install-with-nerves) next, from
normal iOS and over the USB cable:

```sh
git clone https://github.com/mlainez/ipad-bootloader
cd ipad-bootloader
./install        # "Use what is there": yes
```

Every restart, including the one after `mix upload`, then comes back to Nerves without a tap.

Options of `prepare`: `--ipsw FILE` to use an IPSW you already have. Options
of `install`: `--force-firmware` to start over, `--yes` to accept the warning
without being asked, and the environment variable `IPAD_SSH` to change the
`ssh` command. iOS 5's SSH server needs the older key algorithms, which the
default command enables:

```sh
IPAD_SSH="ssh -i ~/.ssh/ipad -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa" \
    mix ipad1.install root@IPAD-ADDRESS
```

## Use

1. Connect the iPad to the computer by USB.
2. Tap **Nerves**. The screen goes dark while iOS sleeps, and Nerves starts
   on the wake, about a minute and a half later.
3. The iPad is a USB network device. It gives the computer an address, as
   other Nerves USB gadget targets do, and is the other end of that link:

   ```sh
   ssh 172.31.x.y        # the computer's address, last number minus one
   ```

To update the firmware, build it and upload it as usual (`mix upload`). The
upload ends with a restart, which lands in iOS; tap **Nerves** again (with
ipad-bootloader, it starts by itself). The
new firmware gets one trial start. If it does not validate itself (the
example does so once all its applications have started), the next start goes
back to the previous firmware.

Without the screen, start Nerves from the computer:

```sh
ssh root@IPAD-ADDRESS /usr/libexec/nerves-ipad1-helper boot
```

With ipad-bootloader installed, use `ipad-boot boot nerves` there instead.
`… helper check` reports what a start would do without doing it. The
helper's log is `/var/log/nerves-ipad1.log` on iOS.

### Sleep

`System.cmd("ipad1-sleep", [])` sleeps until Home or Sleep is pressed or the
screen is touched; `System.cmd("ipad1-sleep", ["600"])` also wakes after 600 s.
Wi-Fi and Bluetooth connections are lost and the USB cable's network drops.
`heart` does not watch Erlang for the 15 minutes after a sleep. An iPad that
does not wake is restarted by its watchdog within three minutes.

### Bluetooth

`System.cmd("ipad1-bluetooth", ["start"])` starts D-Bus and BlueZ's
`bluetoothd`; `stop` and `restart` do what they say. Nothing starts them at
boot. The adapter is a classic one (Bluetooth 2.1), without Low Energy.
Keyboards and mice become input devices. Pairings are kept in
`/root/bluetooth`.

An application talks to `bluetoothd` over the system bus. By hand, from a
shell, send commands to `bluetoothctl`'s standard input; without a terminal it
prints nothing for commands given as arguments:

```sh
(echo "scan on"; sleep 15; echo devices; sleep 1) | bluetoothctl
```

### Emerge UI

[Emerge](https://hex.pm/packages/emerge) 0.5.1 runs from its precompiled
library, drawn by the GPU or the CPU. This system does not export `TARGET_ABI`,
so set it for the build:

```bash
TARGET_ABI=gnueabihf MIX_TARGET=ipad1_1 mix firmware
```

with `config :emerge, compiled_backends: [drm: [:raster, :opengl]]` in
`config/config.exs`, and `%Emerge.Config.DRM{card: "/dev/dri/card0"}` with
`%Emerge.Config.Renderer{api: :opengl}` in the viewport (`:raster` for the CPU).
Frames a second, full screen:

| Scene | GPU | CPU |
|---|---|---|
| One moving card | 60 | 60 |
| Four moving cards with blurred shadows | 50 | 42 |
| The whole background an animated gradient | 16 | 21 |

The GPU is slow at computing every pixel of the screen, so keep animated
gradients small. The first frame takes about two seconds, while the shaders
are compiled.

## When something goes wrong

- **Nerves does not come up.** If the kernel started but could not reach the
  root filesystem, the iPad's screen says why, a root shell is available on
  the USB serial port (`/dev/ttyACM0` on the computer), and the iPad returns
  to iOS by itself after ten minutes.
- **The iPad stays dark.** Hold Home and Power until the Apple logo appears;
  it starts iOS.
- **Start over.** `mix ipad1.install --force-firmware root@IPAD-ADDRESS`
  rewrites the firmware and erases Nerves' application data.

Removing the package (`dpkg -r local.nerves.ipad1`) removes the launcher. It
does **not** give the 1 GiB back to iOS: there is no tool here to remove the
partition and grow Data again. Restoring the iPad with iTunes does.

## What works

Checked on two iPad1,1 (16 GB, iOS 5.1.1):

| | |
|---|---|
| Internal flash, read and write, through iOS's own FTL | yes; see [the limits](docs/DESIGN.md#the-flash-k48yaftl-over-nbd) |
| The launcher's start, slot A's root, the application partition | yes |
| Application data kept across a restart through iOS | yes |
| Renaming a "Linux" partition to "Nerves" from iOS | yes |
| USB networking and SSH | yes |
| The iPad's own serial number | provided by the launcher |
| Wi-Fi (`VintageNetWiFi`, WPA2), with Apple's firmware copied from iOS | yes |
| Firmware upload (`mix upload`) into the other slot, its trial start and validation | yes |
| Revert of an upgrade that does not validate | not yet checked on a device |
| Shrinking Data and adding "Nerves" from iOS | yes, on an iPad with its original partitions |
| Screen through DRM (`/dev/dri/card0`): page flips at 60 Hz | yes |
| GPU (PowerVR SGX535): OpenGL ES 2 through EGL and GBM, `/dev/dri/renderD128` | yes |
| Touchscreen, with Apple's firmware and the iPad's calibration copied from iOS | yes, up to 11 fingers, restarts by itself; one finger tried |
| Speakers and microphone (ALSA) | yes |
| Headphones, switched to and from by the plug | yes |
| Headset buttons (play/pause, volume) | yes |
| Headset microphone | not checked with a voice yet |
| Bluetooth adapter (`hci0`), with Apple's firmware copied from iOS | starts and scans with BlueZ (`ipad1-bluetooth start`); no device paired yet |
| Accelerometer, compass, light sensor (IIO), clock, buttons | yes |
| CPU at 500 MHz or 1 GHz by load | yes |
| USB host, through `/sys/class/usb_role` | the controllers start; no device tried |
| Sleep, with `ipad1-sleep [SECONDS]` | yes, woken by its alarm; Home, Sleep and touch not tried in Nerves. One sleep in testing did not come back and the watchdog restarted the iPad; the cause is not known |
| Dock video output, with `modprobe s5l8930x-dp` (`/dev/dri/card2`) | the driver loads and its display pipe runs at 60 Hz; no adapter or picture tried |
| Video decoder (H.264, `vxd375` render node), with Apple's firmware taken from the IPSW | yes: 512x288 at 50 frames a second in Emerge, 1280x720 decodes in 12 ms a frame; no player included yet |
| 3G and GPS | no |
| Starting without iOS | no |

## Development

`scripts/test` runs on the computer: the partition planner (on real tables
when `GPT_FIXTURE_DIR` points at captures), the firmware environment editor,
slot selection, the firmware region, the search for Apple's
Bluetooth firmware, the whole install–upgrade–revert
sequence on a disk image made by `fwup`, the package writer, the derivation
of Apple's files (when the IPSW is cached), and, when ARM emulation is
available, the initramfs's own scripts with the hardware mocked.

The launcher's iOS programs need Apple's `ld64` linker to build, which most
computers do not have, so `ios/prebuilt` carries them built from the sources
in `ios/`. The build is reproducible: with
[cctools-port](https://github.com/tpoechtrager/cctools-port) and
[ldid](https://github.com/ProcursusTeam/ldid) set in `local.conf` (see
`local.conf.example`), `scripts/build-ios-programs` rebuilds them byte for
byte. `scripts/test` fails if `ios/prebuilt` is older than its sources.

| | |
|---|---|
| `nerves_defconfig`, `linux/`, `dts/` | Buildroot configuration, kernel patches and configuration, device tree |
| `packages/k48-nand/` | the flash tools: identification, the YAFTL writer and its NBD server |
| `initramfs/` | the init script that leads to the root filesystem |
| `boot/` | builds a slot's boot image; the trampoline iBEC jumps to |
| `fwup.conf`, `fwup-ops.conf`, `fwup_include/` | disk layout, firmware tasks, runtime operations |
| `rootfs_overlay/` | erlinit configuration, the pre-run script and the VM wrapper |
| `ios/` | the launcher app, its root helper, k48ap-hold, the partition tool, the package's scripts, Apple's file derivation |
| `lib/` | the `ipad1.prepare` and `ipad1.install` Mix tasks |
| `scripts/` | `prepare`, `install`, `test`, `build-ios-programs` |
| `example/` | a firmware project that uses this system |

## Licence and credits

GPL-2.0-only; see [LICENSE](LICENSE). The Nerves logo is used under the
Nerves project's trademark guidelines
([ios/assets/LicenseRef-Nerves-Logo.txt](ios/assets/LicenseRef-Nerves-Logo.txt));
this project is not affiliated with or endorsed by the Nerves project or by
Apple.

This work stands on:

- [Project Cascadia](https://github.com/rzxvx/Project-Cascadia), whose iPad 2
  NAND tools (`k93nand`, `k93yaftl`) the flash tools here are ported from, and
  whose SD host driver the kernel uses
- `nerves_system_ipad2_1`, whose structure, firmware layout and launcher this
  system follows
- Intel's psb and Cedarview DRM drivers and psb_video, whose register names and
  stream format the video decoder's driver follows
- iBoot32Patcher by iH8sn0w, whose signature patches for these loaders are
  reproduced as byte patches
- the Nerves project
