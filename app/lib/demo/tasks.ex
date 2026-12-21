defmodule Demo.Tasks do
  import Ecto.Query
  alias Demo.Repo
  alias Demo.Tasks.Task

  @reactions [
    {"👍", "Thumbs up"},
    {"👎", "Thumbs down"},
    {"😄", "Laugh"},
    {"🎉", "Hooray"},
    {"😕", "Confused"},
    {"❤️", "Heart"},
    {"🚀", "Rocket"},
    {"👀", "Eyes"}
  ]
  @emojis Enum.map(@reactions, &elem(&1, 0))
  @counter_name "main"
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

  def cluster_aware?, do: true

  def reactions, do: @reactions

  def fetch_board_snapshot(actor_id) do
    actor_id = normalize_actor_id(actor_id)

    with_primary(:fetch_board_snapshot, [actor_id], fn ->
      tasks = Task |> order_by([t], desc: t.id) |> Repo.all()
      counts = query_reaction_counts(actor_id)
      counter = query_counter()
      {:ok, %{tasks: tasks, reaction_counts: counts, counter: counter}}
    end)
  end

  def reaction_counts(actor_id) do
    actor_id = normalize_actor_id(actor_id)

    with_primary(:reaction_counts, [actor_id], fn ->
      query_reaction_counts(actor_id)
    end)
  end

  def toggle_reaction(task_id, actor_id, emoji) when emoji in @emojis do
    actor_id = normalize_actor_id(actor_id)

    with_primary(:toggle_reaction, [task_id, actor_id, emoji], fn ->
      reaction = [task_id: task_id, actor_id: actor_id, emoji: emoji]

      try do
        Repo.transact(fn ->
          case Repo.delete_all(from r in "task_reactions", where: ^reaction) do
            {count, _} when count > 0 ->
              {:ok, :removed}

            {0, _} ->
              if Repo.exists?(from t in Task, where: t.id == ^task_id) do
                Repo.insert_all("task_reactions", [reaction], on_conflict: :nothing)
                {:ok, :added}
              else
                {:error, :task_not_found}
              end
          end
        end)
      rescue
        e ->
          cond do
            fk_violation_error?(e) -> {:error, :task_not_found}
            missing_table_error?(e) -> {:error, :table_missing}
            true -> reraise e, __STACKTRACE__
          end
      end
    end)
  end

  def toggle_reaction(_, _, _), do: {:error, :invalid_emoji}

  def get_counter do
    with_primary(:get_counter, [], fn ->
      query_counter()
    end)
  end

  def adjust_counter(delta) when is_integer(delta) do
    with_primary(:adjust_counter, [delta], fn ->
      try do
        Repo.transact(fn ->
          Repo.insert_all(
            "board_counters",
            [[name: @counter_name, value: 0]],
            on_conflict: :nothing
          )

          from(c in "board_counters", where: c.name == ^@counter_name)
          |> Repo.update_all(inc: [value: delta])

          {:ok, query_counter()}
        end)
      rescue
        e ->
          if missing_table_error?(e), do: {:error, :table_missing}, else: reraise(e, __STACKTRACE__)
      end
    end)
  end

  def list_tasks do
    with_primary(:list_tasks, [], fn ->
      Task |> order_by([t], desc: t.id) |> Repo.all()
    end)
  end

  def create_task(attrs) do
    with_primary(:create_task, [attrs], fn ->
      %Task{}
      |> Task.changeset(attrs)
      |> Repo.insert()
    end)
  end

  def cycle_status(%Task{} = task) do
    with_primary(:cycle_status, [task], fn ->
      next =
        case task.status do
          "todo" -> "doing"
          "doing" -> "done"
          _ -> "todo"
        end

      task
      |> Task.changeset(%{status: next})
      |> Repo.update()
    end)
  end

  def delete_task(%Task{} = task) do
    with_primary(:delete_task, [task], fn ->
      Repo.delete(task)
    end)
  end

  def get_task(id) do
    with_primary(:get_task, [id], fn ->
      Repo.get(Task, id)
    end)
  end

  def get_task!(id) do
    case with_primary(:get_task!, [id], fn ->
           Repo.get!(Task, id)
         end) do
      {:error, :primary_unreachable} ->
        raise RuntimeError, "Primary database unreachable"

      task ->
        task
    end
  end

  defp query_reaction_counts(actor_id) do
    from(r in "task_reactions",
      group_by: [r.task_id, r.emoji],
      select: {r.task_id, r.emoji, count(), filter(count(), r.actor_id == ^actor_id)}
    )
    |> Repo.all()
    |> Enum.reduce(%{}, fn {task_id, emoji, count, mine}, tasks ->
      summary = %{count: count, mine?: mine > 0}
      Map.update(tasks, task_id, %{emoji => summary}, &Map.put(&1, emoji, summary))
    end)
  rescue
    e ->
      if missing_table_error?(e), do: %{}, else: reraise(e, __STACKTRACE__)
  end

  defp query_counter do
    Repo.one(from c in "board_counters", where: c.name == ^@counter_name, select: c.value) || 0
  rescue
    e ->
      if missing_table_error?(e), do: 0, else: reraise(e, __STACKTRACE__)
  end

  defp normalize_actor_id(id) when is_binary(id), do: id
  defp normalize_actor_id(_), do: ""

  defp sqlite_adapter? do
    function_exported?(Repo, :__adapter__, 0) and
      Repo.__adapter__() == Ecto.Adapters.SQLite3
  end

  defp primary_route do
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

  defp with_primary(fun, args, local_fn) do
    case primary_route() do
      :local ->
        run_local(local_fn)

      :unreachable ->
        {:error, :primary_unreachable}

      {:remote, primary} ->
        case :rpc.call(primary, __MODULE__, fun, args, 5_000) do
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

  defp db_unavailable_error?(%{__struct__: DBConnection.ConnectionError}), do: true
  defp db_unavailable_error?(%{__struct__: Postgrex.Error, postgres: nil}), do: true

  defp db_unavailable_error?(%{__struct__: Postgrex.Error, postgres: %{code: code}})
       when code in @pg_unavailable_codes,
       do: true

  defp db_unavailable_error?(%{
         __struct__: Postgrex.Error,
         postgres: %{code: :query_canceled, message: msg}
       })
       when is_binary(msg) do
    Regex.match?(~r/timeout|disconnect|conflict with recovery|terminating|closed/i, msg)
  end

  defp db_unavailable_error?(%{
         __struct__: Postgrex.Error,
         postgres: %{code: :query_canceled},
         message: msg
       })
       when is_binary(msg) do
    Regex.match?(~r/timeout|disconnect|conflict with recovery|terminating|closed/i, msg)
  end

  defp db_unavailable_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(
      ~r/database is locked|database is busy|unable to open|readonly|disk i\/o error|attempt to write a readonly|database disk image is malformed|corrupt/i,
      msg
    )
  end

  defp db_unavailable_error?(_), do: false

  defp fk_violation_error?(%{
         __struct__: Postgrex.Error,
         postgres: %{code: :foreign_key_violation}
       }),
       do: true

  defp fk_violation_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(~r/FOREIGN KEY constraint failed/i, msg)
  end

  defp fk_violation_error?(_), do: false

  defp missing_table_error?(%{
         __struct__: Postgrex.Error,
         postgres: %{code: :undefined_table}
       }),
       do: true

  defp missing_table_error?(%{__struct__: Exqlite.Error, message: msg}) when is_binary(msg) do
    Regex.match?(~r/no such table/i, msg)
  end

  defp missing_table_error?(_), do: false

  defp db_unavailable_exit?(:timeout), do: true
  defp db_unavailable_exit?(:noproc), do: true
  defp db_unavailable_exit?(:noconnection), do: true

  defp db_unavailable_exit?(reason)
       when is_tuple(reason) and elem(reason, 0) in [:timeout, :noproc, :shutdown, :noconnection],
       do: true

  defp db_unavailable_exit?(_), do: false
end
