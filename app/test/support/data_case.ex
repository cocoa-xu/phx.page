defmodule Demo.DataCase do
  @moduledoc """
  Test case template for tests that access the database through `Demo.Repo`.
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      alias Demo.Repo

      import Ecto
      import Ecto.Changeset
      import Ecto.Query
      import Demo.DataCase
    end
  end

  setup tags do
    Demo.DataCase.setup_sandbox(tags)
    :ok
  end

  def setup_sandbox(tags) do
    pid = Ecto.Adapters.SQL.Sandbox.start_owner!(Demo.Repo, shared: not tags[:async])

    on_exit(fn ->
      :persistent_term.erase(:phx_cluster_primary)
      Ecto.Adapters.SQL.Sandbox.stop_owner(pid)
    end)
  end

  def errors_on(changeset) do
    Ecto.Changeset.traverse_errors(changeset, fn {message, opts} ->
      Regex.replace(~r"%{(\w+)}", message, fn _, key ->
        opts |> Keyword.get(String.to_existing_atom(key), key) |> to_string()
      end)
    end)
  end
end
