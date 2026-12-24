# Changelog

## Unreleased

* New hardware: touchscreen, sound, Bluetooth, accelerometer, compass, light
  sensor, clock, buttons, headphone jack, CPU speed by load and USB host.
  The touchscreen, Bluetooth and the video decoder need the new launcher
  package: run `mix ipad1.prepare` and `mix ipad1.install` again
* OpenGL ES 2 on the GPU, through the `powervr_sgx` kernel driver and Mesa
* `ipad1-sleep [SECONDS]` puts the iPad to sleep
* A driver for the H.264 video decoder (`vxd375`)
* BlueZ, started by `ipad1-bluetooth start`
* A driver for video on the dock connector, not yet tried with an adapter:
  `modprobe s5l8930x-dp`
* The screen is a DRM device with page flips; `/dev/fb0` is still there
* On a computer's USB port the battery no longer drains: the screen starts at
  half its range and the charger takes 500 mA (`ipad1-power`)
* Flash reads go through the DMA controller and its AES engine, on both buses
  at once
* The processor's L2 cache is on
* The installer makes the partition on an iPad whose Data partition is as iOS
  made it, and accepts the hard link count the jailbreak leaves wrong at every
  start

## v0.1.0

First release. Experimental: read the warning in the README.

* Nerves on the internal flash of an iPad1,1 running jailbroken iOS 5.1.1,
  started from a launcher on the iOS home screen
* The flash through iOS's own translation layer (VSVFL, YAFTL, LwVM), served
  to Linux over NBD by `k48yaftl`, with its own garbage collector
* A/B firmware slots, each with its own kernel, with a trial start after an
  upgrade and an automatic revert when the new firmware does not validate
* USB networking with `VintageNetDirect` and SSH; the iPad's own serial
  number; Apple's Wi-Fi firmware copied from iOS at each start
* `mix ipad1.prepare` and `mix ipad1.install` (or `scripts/prepare` and
  `scripts/install`) to prepare the launcher package from Apple's IPSW,
  fetched from Apple, and to install it with the firmware over SSH
* Tested on one 16 GB iPad1,1
