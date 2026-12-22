if Code.ensure_loaded?(LiveDebugger.API.System.Module) do
  defmodule Demo.FastLiveDebuggerModuleAPI do
    @moduledoc """
    Zero-fork `LiveDebugger.API.System.Module` implementation that avoids
    scanning and loading 1,680+ unrelated OTP/dependency `.beam` files during
    LiveDebugger `TracingManager` startup.

    Returns all already-loaded modules plus any unloaded `.beam` files belonging
    to the local `:demo` application, while delegating all other callbacks to
    `LiveDebugger.API.System.Module.Impl`.
    """

    @behaviour LiveDebugger.API.System.Module

    alias LiveDebugger.API.System.Module.Impl

    @impl true
    def all() do
      loaded_entries = :code.all_loaded()
      loaded_names = MapSet.new(loaded_entries, fn {mod, _path} -> Atom.to_string(mod) end)

      loaded_tuples =
        Enum.map(loaded_entries, fn {mod, path} ->
          {Atom.to_charlist(mod), normalize_path(path), true}
        end)

      unloaded_app_tuples =
        app_ebin_dirs()
        |> Enum.flat_map(&unloaded_beams_in_dir(&1, loaded_names))
        |> Enum.uniq_by(fn {mod_charlist, _path, _loaded} -> mod_charlist end)

      loaded_tuples ++ unloaded_app_tuples
    end

    @impl true
    def loaded?(module), do: Impl.loaded?(module)

    @impl true
    def behaviours(module), do: Impl.behaviours(module)

    @impl true
    def live_module?(module), do: Impl.live_module?(module)

    defp normalize_path(path) when is_list(path), do: path
    defp normalize_path(path) when is_atom(path), do: Atom.to_charlist(path)
    defp normalize_path(path) when is_binary(path), do: String.to_charlist(path)
    defp normalize_path(_), do: ~c""

    defp app_ebin_dirs() do
      otp_app = Application.get_application(__MODULE__) || :demo

      case :code.lib_dir(otp_app) do
        dir when is_list(dir) ->
          ebin = Path.join(List.to_string(dir), "ebin")
          if File.dir?(ebin), do: [ebin], else: []

        _ ->
          []
      end
    end

    defp unloaded_beams_in_dir(dir, loaded_names) do
      case File.ls(dir) do
        {:ok, entries} ->
          for entry <- entries,
              String.ends_with?(entry, ".beam"),
              mod_name = String.trim_trailing(entry, ".beam"),
              not MapSet.member?(loaded_names, mod_name) do
            full_path = Path.join(dir, entry)
            {String.to_charlist(mod_name), String.to_charlist(full_path), false}
          end

        {:error, _} ->
          []
      end
    end
  end
end
