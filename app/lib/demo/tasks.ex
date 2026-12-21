defmodule Demo.Tasks do
  import Ecto.Query
  alias Demo.Repo
  alias Demo.Tasks.Task

  def cluster_aware?, do: true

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
    with_primary(:get_task!, [id], fn ->
      Repo.get!(Task, id)
    end)
  end

  defp remote_primary do
    if Node.alive?() and
         function_exported?(Repo, :__adapter__, 0) and
         Repo.__adapter__() == Ecto.Adapters.SQLite3 do
      primary = :persistent_term.get(:phx_cluster_primary, nil)

      if is_atom(primary) and primary != nil and primary != node() and primary in Node.list() do
        primary
      else
        nil
      end
    else
      nil
    end
  end

  defp with_primary(fun, args, fallback_fn) do
    case remote_primary() do
      nil ->
        fallback_fn.()

      primary ->
        case :rpc.call(primary, __MODULE__, fun, args, 5_000) do
          {:badrpc, {:EXIT, {%Ecto.StaleEntryError{} = err, _stack}}} ->
            raise err

          {:badrpc, _reason} ->
            fallback_fn.()

          result ->
            result
        end
    end
  end
end
