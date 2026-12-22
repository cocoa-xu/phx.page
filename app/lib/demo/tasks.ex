defmodule Demo.Tasks do
  @moduledoc """
  Domain context for Task Board tasks, emoji reactions, and the shared counter.
  """

  import Ecto.Query

  alias Demo.PrimaryProxy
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

  def cluster_aware?, do: true

  def reactions, do: @reactions

  def change_task(%Task{} = task \\ %Task{}, attrs \\ %{}) do
    Task.changeset(task, attrs)
  end

  def fetch_board_snapshot(actor_id) do
    actor_id = normalize_actor_id(actor_id)

    PrimaryProxy.with_primary(__MODULE__, :fetch_board_snapshot, [actor_id], fn ->
      tasks = Task |> order_by([t], desc: t.id) |> Repo.all()
      counts = query_reaction_counts(actor_id)
      counter = query_counter()
      {:ok, %{tasks: tasks, reaction_counts: counts, counter: counter}}
    end)
  end

  def reaction_counts(actor_id) do
    actor_id = normalize_actor_id(actor_id)

    PrimaryProxy.with_primary(__MODULE__, :reaction_counts, [actor_id], fn ->
      query_reaction_counts(actor_id)
    end)
  end

  def toggle_reaction(task_id, actor_id, emoji) when emoji in @emojis do
    actor_id = normalize_actor_id(actor_id)

    PrimaryProxy.with_primary(__MODULE__, :toggle_reaction, [task_id, actor_id, emoji], fn ->
      reaction = [task_id: task_id, actor_id: actor_id, emoji: emoji]

      try do
        Repo.transact(fn ->
          case Repo.delete_all(from r in "task_reactions", where: ^reaction) do
            {count, _} when count > 0 ->
              {:ok, :removed}

            {0, _} ->
              if Repo.exists?(from t in Task, where: t.id == ^task_id) do
                case Repo.insert_all("task_reactions", [reaction], on_conflict: :nothing) do
                  {1, _} -> {:ok, :added}
                  {0, _} -> {:ok, :unchanged}
                end
              else
                {:error, :task_not_found}
              end
          end
        end)
      rescue
        e ->
          cond do
            PrimaryProxy.fk_violation_error?(e) -> {:error, :task_not_found}
            PrimaryProxy.missing_table_error?(e) -> {:error, :table_missing}
            true -> reraise e, __STACKTRACE__
          end
      end
    end)
  end

  def toggle_reaction(_, _, _), do: {:error, :invalid_emoji}

  def get_counter do
    PrimaryProxy.with_primary(__MODULE__, :get_counter, [], fn ->
      query_counter()
    end)
  end

  def adjust_counter(delta) when is_integer(delta) do
    PrimaryProxy.with_primary(__MODULE__, :adjust_counter, [delta], fn ->
      try do
        case Repo.insert_all(
               "board_counters",
               [%{name: @counter_name, value: delta}],
               on_conflict: [inc: [value: delta]],
               conflict_target: :name,
               returning: [:value]
             ) do
          {1, [%{value: new_value}]} -> {:ok, new_value}
          _ -> {:ok, query_counter()}
        end
      rescue
        e ->
          if PrimaryProxy.missing_table_error?(e),
            do: {:error, :table_missing},
            else: reraise(e, __STACKTRACE__)
      end
    end)
  end

  def list_tasks do
    PrimaryProxy.with_primary(__MODULE__, :list_tasks, [], fn ->
      Task |> order_by([t], desc: t.id) |> Repo.all()
    end)
  end

  def create_task(attrs) do
    PrimaryProxy.with_primary(__MODULE__, :create_task, [attrs], fn ->
      %Task{}
      |> Task.changeset(attrs)
      |> Repo.insert()
    end)
  end

  def cycle_status(%Task{} = task) do
    PrimaryProxy.with_primary(__MODULE__, :cycle_status, [task], fn ->
      task
      |> Task.changeset(%{status: Task.next_status(task.status)})
      |> Repo.update()
    end)
  end

  def cycle_status_by_id(id) when is_integer(id) do
    PrimaryProxy.with_primary(__MODULE__, :cycle_status_by_id, [id], fn ->
      case Repo.get(Task, id) do
        nil ->
          {:error, :not_found}

        task ->
          try do
            task
            |> Task.changeset(%{status: Task.next_status(task.status)})
            |> Repo.update()
          rescue
            Ecto.StaleEntryError -> {:error, :not_found}
          end
      end
    end)
  end

  def delete_task(%Task{} = task) do
    PrimaryProxy.with_primary(__MODULE__, :delete_task, [task], fn ->
      Repo.delete(task)
    end)
  end

  def delete_task_by_id(id) when is_integer(id) do
    PrimaryProxy.with_primary(__MODULE__, :delete_task_by_id, [id], fn ->
      case Repo.delete_all(from t in Task, where: t.id == ^id) do
        {count, _} when count > 0 -> :ok
        {0, _} -> {:error, :not_found}
      end
    end)
  end

  def get_task(id) do
    PrimaryProxy.with_primary(__MODULE__, :get_task, [id], fn ->
      Repo.get(Task, id)
    end)
  end

  def get_task!(id) do
    case PrimaryProxy.with_primary(__MODULE__, :get_task!, [id], fn ->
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
      if PrimaryProxy.missing_table_error?(e), do: %{}, else: reraise(e, __STACKTRACE__)
  end

  defp query_counter do
    Repo.one(from c in "board_counters", where: c.name == ^@counter_name, select: c.value) || 0
  rescue
    e ->
      if PrimaryProxy.missing_table_error?(e), do: 0, else: reraise(e, __STACKTRACE__)
  end

  defp normalize_actor_id(id) when is_binary(id), do: id
  defp normalize_actor_id(_), do: ""
end
