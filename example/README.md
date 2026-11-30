# Example firmware for the iPad1,1

A minimal Nerves project that uses `nerves_system_ipad1_1` from the parent
directory. It brings up USB networking (the iPad hands the computer an
address), SSH with the keys in `~/.ssh/id_*.pub`, and the IEx prompt on the
iPad's screen.

Read the system's [README](../README.md) first, including its warning, then:

```sh
export MIX_TARGET=ipad1_1
mix deps.get
mix firmware
mix ipad1.prepare --yes
mix ipad1.install root@IPAD-ADDRESS
```

`NERVES_SSH_EXTRA_KEYS` adds public key files to the ones the firmware
accepts, separated by `:`.
