defmodule Demo.Tasks.Task do
  use Ecto.Schema
  import Ecto.Changeset

  schema "tasks" do
    field :title, :string
    field :status, :string, default: "todo"
    field :priority, :string, default: "normal"

    timestamps()
  end

  def changeset(task, attrs) do
    task
    |> cast(attrs, [:title, :status, :priority])
    |> validate_required([:title])
    |> validate_inclusion(:status, ["todo", "doing", "done"])
    |> validate_inclusion(:priority, ["low", "normal", "high"])
  end
end
