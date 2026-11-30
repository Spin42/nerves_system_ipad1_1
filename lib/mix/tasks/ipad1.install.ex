defmodule Mix.Tasks.Ipad1.Install do
  @shortdoc "Installs the launcher and this project's firmware on a jailbroken iPad1,1"
  @moduledoc """
  Installs the iOS launcher package made by `mix ipad1.prepare` and this
  project's firmware on a jailbroken iPad1,1, over SSH to its iOS.

      MIX_TARGET=ipad1_1 mix firmware
      MIX_TARGET=ipad1_1 mix ipad1.install root@192.168.1.20

  The first run makes the 1 GiB Nerves partition and asks for one restart
  of the iPad; run the same command again afterwards. Once firmware is
  installed, update it from Nerves with `mix upload`.

  `IPAD_SSH` replaces the ssh command; the default accepts the RSA host
  keys and signatures that iOS 5's OpenSSH offers.

  Options:

    * `--force-firmware` - write the firmware even if the Nerves disk holds
      some, erasing the application data
    * `--yes` - accept the risks without being asked
  """
  use Mix.Task

  alias NervesSystemIpad11.Script

  @impl Mix.Task
  def run(args) do
    Script.check_target!()
    {opts, rest} = OptionParser.parse!(args, strict: [force_firmware: :boolean, yes: :boolean])

    target =
      case rest do
        [target] -> target
        _ -> Mix.raise("Usage: mix ipad1.install [--force-firmware] [--yes] root@IPAD-ADDRESS")
      end

    app = Mix.Project.config()[:app]
    firmware = Path.join([Mix.Project.build_path(), "nerves", "images", "#{app}.fw"])
    unless File.exists?(firmware), do: Mix.raise("No firmware at #{firmware}: run mix firmware first")

    package =
      Path.join(Script.out_dir(), "nerves-ipad1_1-*.deb")
      |> Path.wildcard()
      |> Enum.max_by(&File.stat!(&1, time: :posix).mtime, fn -> nil end)

    unless package, do: Mix.raise("No launcher package: run mix ipad1.prepare first")

    unless opts[:yes] || Mix.shell().yes?(Script.notice() <> "\nAccept and continue?") do
      Mix.raise("Nothing was changed")
    end

    Script.run!(
      "install",
      ["--package", package, "--firmware", firmware, "--yes"] ++
        if(opts[:force_firmware], do: ["--force-firmware"], else: []) ++ [target]
    )
  end
end
