defmodule Demo.Tasks do
  import Ecto.Query
  alias Demo.Repo
  alias Demo.Tasks.Task

  def list_tasks do
    Task |> order_by([t], desc: t.id) |> Repo.all()
  end

  def create_task(attrs) do
    %Task{}
    |> Task.changeset(attrs)
    |> Repo.insert()
  end

  def cycle_status(%Task{} = task) do
    next =
      case task.status do
        "todo" -> "doing"
        "doing" -> "done"
        _ -> "todo"
      end

    task
    |> Task.changeset(%{status: next})
    |> Repo.update()
  end

  def delete_task(%Task{} = task), do: Repo.delete(task)
  def get_task(id), do: Repo.get(Task, id)
  def get_task!(id), do: Repo.get!(Task, id)
end
