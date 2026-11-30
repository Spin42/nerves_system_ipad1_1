# Changelog

## v0.1.0

First release. Experimental: read the warning in the README.

* Nerves on the internal flash of an iPad2,1 running jailbroken iOS 9.3.5,
  started from a launcher on the iOS home screen
* A/B firmware slots, each with its own kernel, with a trial start after an
  upgrade and an automatic revert when the new firmware does not validate
* USB networking with `VintageNetDirect`, SSH and `mix upload`
* IEx on the iPad's screen, hardware watchdog for `nerves_heart`, the iPad's
  own serial number
* `mix ipad2.prepare` and `mix ipad2.install` (or `scripts/prepare` and
  `scripts/install`) to prepare the launcher package from Apple's IPSW and
  kloader, fetched from their original sources, and to install it with the
  firmware over SSH
* Tested on one MC769E/A; the flash driver supports only the `020076P` flash
  package
