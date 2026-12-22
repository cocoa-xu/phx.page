defmodule Demo.Tasks.Task do
  use Ecto.Schema
  import Ecto.Changeset

  @statuses ~w(todo doing done)
  @priorities ~w(low normal high)

  schema "tasks" do
    field :title, :string
    field :status, :string, default: "todo"
    field :priority, :string, default: "normal"

    timestamps()
  end

  def statuses, do: @statuses
  def priorities, do: @priorities

  def next_status("todo"), do: "doing"
  def next_status("doing"), do: "done"
  def next_status(_), do: "todo"

  def changeset(task, attrs) do
    task
    |> cast(attrs, [:title, :status, :priority])
    |> update_change(:title, fn title ->
      if is_binary(title), do: String.trim(title), else: title
    end)
    |> validate_required([:title])
    |> validate_length(:title, min: 1, max: 200)
    |> validate_inclusion(:status, @statuses)
    |> validate_inclusion(:priority, @priorities)
  end
end
