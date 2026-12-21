defmodule Demo.Repo.Migrations.CreateTaskReactions do
  use Ecto.Migration

  def change do
    create table(:task_reactions, primary_key: false) do
      add :task_id, references(:tasks, on_delete: :delete_all), primary_key: true, null: false
      add :actor_id, :string, primary_key: true, null: false
      add :emoji, :string, primary_key: true, null: false
    end
  end
end
