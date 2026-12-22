defmodule Demo.PrimaryProxy do
  @moduledoc """
  Cluster primary routing and narrow database error classification for `Demo.Repo`.

  Routes SQLite writes and reads to the active primary node in distributed meshes
  using `:rpc.call/5` (which runs on `:erpc` internally on OTP 23+ while keeping
  existing error tuple contracts intact) and maps connectivity failures to
  `{:error, :primary_unreachable}` without ever falling back to a stale local DB.
  """

  alias Demo.Repo

  @pg_unavailable_codes [
    :connection_exception,
    :connection_does_not_exist,
    :connection_failure,
    :sqlclient_unable_to_establish_sqlconnection,
    :sqlserver_rejected_establishment_of_sqlconnection,
    :admin_shutdown,
    :crash_shutdown,
    :cannot_connect_now,
    :io_error,
    :read_only_sql_transaction,
    :cannot_execute_in_a_read_only_transaction,
    :too_many_connections
  ]

  @rpc_timeout 5_000

  @spec route() :: :local | :unreachable | {:remote, node()}
  def route do
    if sqlite_adapter?() do
      case :persistent_term.get(:phx_cluster_primary, nil) do
        nil ->
          :local

        :pending ->
          :unreachable

        primary when primary == node() ->
          :local

        primary when is_atom(primary) ->
          if Node.alive?() and primary in Node.list() do
            {:remote, primary}
          else
            :unreachable
          end

        _ ->
          :local
      end
    else
      :local
    end
  end

  @spec with_primary(module(), atom(), list(), (-> term())) :: term()
  def with_primary(module, fun, args, local_fn)
      when is_atom(module) and is_atom(fun) and is_list(args) and is_function(local_fn, 0) do
    case route() do
      :local ->
        run_local(local_fn)

      :unreachable ->
        {:error, :primary_unreachable}

      {:remote, primary} ->
        case :rpc.call(primary, module, fun, args, @rpc_timeout) do
          {:badrpc, {:EXIT, {%Ecto.StaleEntryError{} = err, _stack}}} ->
            raise err

          {:badrpc, {:EXIT, {%Ecto.NoResultsError{} = err, _stack}}} ->
            raise err

          {:badrpc, _reason} ->
            {:error, :primary_unreachable}

          result ->
            result
        end
    end
  end

  @spec db_unavailable_error?(term()) :: boolean()
  def db_unavailable_error?(%{__struct__: DBConnection.ConnectionError}), do: true
  def db_unavailable_error?(%{__struct__: Postgrex.Error, postgres: nil}), do: true

  def db_unavailable_error?(%{__struct__: Postgrex.Error, postgres: %{code: code}})
      when code in @pg_unavailable_codes,
      do: true

  def db_unavailable_error?(%{
        __struct__: Postgrex.Error,
        postgres: %{code: :query_canceled, message: msg}
      })
      when is_binary(msg) do
    Regex.match?(~r/timeout|disconnect|conflict with recovery|terminating|closed/i, msg)
  end

  def db_unavailable_error?(%{
        __struct__: Postgrex.Error,
        postgres: %{code: :query_canceled},
        message: msg
      })
      when is_binary(msg) do
    Regex.match?(~r/timeout|disconnect|conflict with recovery|terminating|closed/i, msg)
  end

  def db_unavailable_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(
      ~r/database is locked|database is busy|unable to open|readonly|disk i\/o error|attempt to write a readonly|database disk image is malformed|corrupt/i,
      msg
    )
  end

  def db_unavailable_error?(_), do: false

  @spec fk_violation_error?(term()) :: boolean()
  def fk_violation_error?(%{
        __struct__: Postgrex.Error,
        postgres: %{code: :foreign_key_violation}
      }),
      do: true

  def fk_violation_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(~r/FOREIGN KEY constraint failed/i, msg)
  end

  def fk_violation_error?(_), do: false

  @spec missing_table_error?(term()) :: boolean()
  def missing_table_error?(%{
        __struct__: Postgrex.Error,
        postgres: %{code: :undefined_table}
      }),
      do: true

  def missing_table_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(~r/no such table/i, msg)
  end

  def missing_table_error?(_), do: false

  @spec db_unavailable_exit?(term()) :: boolean()
  def db_unavailable_exit?(:timeout), do: true
  def db_unavailable_exit?(:noproc), do: true
  def db_unavailable_exit?(:noconnection), do: true

  def db_unavailable_exit?(reason)
      when is_tuple(reason) and elem(reason, 0) in [:timeout, :noproc, :shutdown, :noconnection],
      do: true

  def db_unavailable_exit?(_), do: false

  defp sqlite_adapter? do
    function_exported?(Repo, :__adapter__, 0) and
      Repo.__adapter__() == Ecto.Adapters.SQLite3
  end

  defp run_local(local_fn) do
    local_fn.()
  rescue
    e in [Ecto.StaleEntryError, Ecto.NoResultsError] ->
      reraise e, __STACKTRACE__

    e ->
      if db_unavailable_error?(e) do
        {:error, :primary_unreachable}
      else
        reraise e, __STACKTRACE__
      end
  catch
    :exit, reason ->
      if db_unavailable_exit?(reason) do
        {:error, :primary_unreachable}
      else
        exit(reason)
      end
  end
end
