defmodule Demo.Repo.Migrations.CreateBoardCounters do
  use Ecto.Migration

  def change do
    create table(:board_counters, primary_key: false) do
      add :name, :string, primary_key: true, null: false
      add :value, :integer, null: false, default: 0
    end
  end
end
