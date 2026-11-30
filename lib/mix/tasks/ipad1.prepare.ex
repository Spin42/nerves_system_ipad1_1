defmodule Mix.Tasks.Ipad1.Prepare do
  @shortdoc "Prepares the iOS launcher package for a jailbroken iPad1,1"
  @moduledoc """
  Prepares the iOS launcher package, on this computer.

      MIX_TARGET=ipad1_1 mix ipad1.prepare --yes
      MIX_TARGET=ipad1_1 mix ipad1.prepare --ipsw ~/Downloads/iPad1,1_5.1.1_9B206_Restore.ipsw

  Downloads, unless it is already cached or given, Apple's iPad1,1
  iOS 5.1.1 restore image (about 760 MB, from Apple), checks it against
  Apple's SHA-1, derives Apple's iBSS and iBEC from it, checks them against
  pinned hashes and assembles the package in `_build/<target>_<env>/ipad1_1/`.
  `--yes` allows the download. See the system's README.

  The package contains Apple's code: do not redistribute it.
  """
  use Mix.Task

  alias NervesSystemIpad11.Script

  @impl Mix.Task
  def run(args) do
    Script.check_target!()
    Script.run!("prepare", ["--out", Script.out_dir()] ++ args)
  end
end
