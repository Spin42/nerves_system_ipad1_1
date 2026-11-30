defmodule NervesSystemIpad11.Script do
  @moduledoc false
  # Runs this system's shell scripts for the Mix tasks.

  @root Path.expand("../..", __DIR__)

  @doc "The directory the prepared package goes to, in the current project's build."
  def out_dir, do: Path.join(Mix.Project.build_path(), "ipad1_1")

  @doc "The text a user accepts before installing."
  def notice, do: File.read!(Path.join(@root, "scripts/notice.txt"))

  @doc "Fails unless the current target is this system's."
  def check_target! do
    unless Mix.target() == :ipad1_1 do
      Mix.raise("Run this with MIX_TARGET=ipad1_1 (the current target is #{Mix.target()})")
    end
  end

  @doc "Runs scripts/<name> with arguments, showing its output; raises if it fails."
  def run!(name, args) do
    script = Path.join([@root, "scripts", name])
    {_, status} = System.cmd(script, args, into: IO.stream(:stdio, :line), stderr_to_stdout: true)
    if status != 0, do: Mix.raise("scripts/#{name} failed (exit status #{status})")
    :ok
  end
end
