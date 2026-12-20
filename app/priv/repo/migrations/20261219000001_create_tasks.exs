defmodule Demo.Repo.Migrations.CreateTasks do
  use Ecto.Migration

  def change do
    create table(:tasks) do
      add :title, :string, null: false
      add :status, :string, null: false, default: "todo"
      add :priority, :string, null: false, default: "normal"

      timestamps()
    end
  end
end
