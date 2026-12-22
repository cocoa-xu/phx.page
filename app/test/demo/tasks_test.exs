defmodule Demo.TasksTest do
  use Demo.DataCase, async: false

  alias Demo.Tasks
  alias Demo.Tasks.Task

  test "cluster_aware?/0, reactions/0, and Task enum accessors return expected metadata" do
    assert Tasks.cluster_aware?() == true
    assert Task.statuses() == ~w(todo doing done)
    assert Task.priorities() == ~w(low normal high)
    assert Task.next_status("todo") == "doing"
    assert Task.next_status("doing") == "done"
    assert Task.next_status("done") == "todo"

    reactions = Tasks.reactions()
    assert length(reactions) == 8
    assert Enum.all?(reactions, fn {emoji, label} -> is_binary(emoji) and is_binary(label) end)
  end

  test "CRUD lifecycle for tasks preserves order, status cycling, and deletion" do
    assert Tasks.list_tasks() == []

    assert {:ok, t1} = Tasks.create_task(%{title: "  First task  ", priority: "low"})
    assert t1.title == "First task"
    assert t1.status == "todo"
    assert t1.priority == "low"

    assert {:ok, t2} = Tasks.create_task(%{title: "Second task", status: "doing", priority: "high"})
    assert [%{id: id2}, %{id: id1}] = Tasks.list_tasks()
    assert id2 == t2.id
    assert id1 == t1.id

    assert Tasks.get_task(t1.id).title == "First task"
    assert Tasks.get_task(-999) == nil
    assert Tasks.get_task!(t1.id).id == t1.id
    assert_raise Ecto.NoResultsError, fn -> Tasks.get_task!(-999) end

    assert {:ok, doing} = Tasks.cycle_status(t1)
    assert doing.status == "doing"
    assert {:ok, done} = Tasks.cycle_status(doing)
    assert done.status == "done"
    assert {:ok, todo_again} = Tasks.cycle_status(done)
    assert todo_again.status == "todo"

    assert {:ok, _deleted} = Tasks.delete_task(todo_again)
    assert Tasks.get_task(t1.id) == nil
  end

  test "atomic cycle_status_by_id/1 and delete_task_by_id/1 handle updates, cascades, and missing IDs" do
    assert {:ok, task} = Tasks.create_task(%{title: "Atomic task"})
    [{emoji, _} | _] = Tasks.reactions()
    assert {:ok, :added} = Tasks.toggle_reaction(task.id, "actor-atomic", emoji)

    assert {:ok, doing} = Tasks.cycle_status_by_id(task.id)
    assert doing.status == "doing"
    assert {:ok, done} = Tasks.cycle_status_by_id(task.id)
    assert done.status == "done"
    assert {:error, :not_found} = Tasks.cycle_status_by_id(-9999)

    assert :ok = Tasks.delete_task_by_id(task.id)
    assert {:error, :not_found} = Tasks.delete_task_by_id(task.id)
    assert Tasks.reaction_counts("actor-atomic") == %{}
  end

  test "create_task/1 trims titles safely and validates blank, nil, length, status, and priority" do
    assert {:error, nil_cs} = Tasks.create_task(%{title: nil})
    assert "can't be blank" in errors_on(nil_cs).title

    assert {:error, ws_cs} = Tasks.create_task(%{title: "    "})
    assert "can't be blank" in errors_on(ws_cs).title

    assert {:error, long_cs} = Tasks.create_task(%{title: String.duplicate("a", 201)})
    assert "should be at most 200 character(s)" in errors_on(long_cs).title

    assert {:ok, max_task} = Tasks.create_task(%{title: String.duplicate("b", 200)})
    assert String.length(max_task.title) == 200

    assert {:error, bad_status} = Tasks.create_task(%{title: "Valid", status: "archived"})
    assert "is invalid" in errors_on(bad_status).status

    assert {:error, bad_priority} = Tasks.create_task(%{title: "Valid", priority: "urgent"})
    assert "is invalid" in errors_on(bad_priority).priority
  end

  test "toggle_reaction/3 and reaction_counts/1 track per-actor reactions and handle invalid input" do
    assert {:ok, task} = Tasks.create_task(%{title: "Reactable"})
    [{emoji, _label}, {emoji2, _} | _] = Tasks.reactions()

    assert {:error, :invalid_emoji} = Tasks.toggle_reaction(task.id, "actor-a", "not-an-emoji")
    assert {:error, :task_not_found} = Tasks.toggle_reaction(-12345, "actor-a", emoji)

    assert {:ok, :added} = Tasks.toggle_reaction(task.id, "actor-a", emoji)
    assert {:ok, :added} = Tasks.toggle_reaction(task.id, "actor-b", emoji)
    assert {:ok, :added} = Tasks.toggle_reaction(task.id, "actor-b", emoji2)

    counts_a = Tasks.reaction_counts("actor-a")
    assert counts_a[task.id][emoji] == %{count: 2, mine?: true}
    assert counts_a[task.id][emoji2] == %{count: 1, mine?: false}

    counts_nil = Tasks.reaction_counts(nil)
    assert counts_nil[task.id][emoji] == %{count: 2, mine?: false}

    assert {:ok, :removed} = Tasks.toggle_reaction(task.id, "actor-a", emoji)
    counts_a_after = Tasks.reaction_counts("actor-a")
    assert counts_a_after[task.id][emoji] == %{count: 1, mine?: false}

    assert {:ok, _} = Tasks.delete_task(task)
    assert Tasks.reaction_counts("actor-b") == %{}
  end

  test "single-statement adjust_counter/1 handles negative initial delta and fetch_board_snapshot/1 stays consistent" do
    assert Tasks.get_counter() == 0
    assert {:ok, -3} = Tasks.adjust_counter(-3)
    assert {:ok, 2} = Tasks.adjust_counter(5)
    assert {:ok, 2} = Tasks.adjust_counter(0)
    assert Tasks.get_counter() == 2

    assert {:ok, task} = Tasks.create_task(%{title: "Snapshot task"})
    [{emoji, _} | _] = Tasks.reactions()
    assert {:ok, :added} = Tasks.toggle_reaction(task.id, "actor-snap", emoji)

    assert {:ok, snapshot} = Tasks.fetch_board_snapshot("actor-snap")
    assert Enum.map(snapshot.tasks, & &1.id) == [task.id]
    assert snapshot.counter == 2
    assert snapshot.reaction_counts[task.id][emoji] == %{count: 1, mine?: true}
  end

  test "primary partition (:pending or disconnected remote) returns :primary_unreachable without local fallback" do
    assert {:ok, task} = Tasks.create_task(%{title: "Before partition"})
    [{emoji, _} | _] = Tasks.reactions()

    for primary_marker <- [:pending, :"offline_primary@127.0.0.1"] do
      :persistent_term.put(:phx_cluster_primary, primary_marker)

      assert {:error, :primary_unreachable} = Tasks.list_tasks()
      assert {:error, :primary_unreachable} = Tasks.create_task(%{title: "Blocked"})
      assert {:error, :primary_unreachable} = Tasks.cycle_status(task)
      assert {:error, :primary_unreachable} = Tasks.cycle_status_by_id(task.id)
      assert {:error, :primary_unreachable} = Tasks.delete_task(task)
      assert {:error, :primary_unreachable} = Tasks.delete_task_by_id(task.id)
      assert {:error, :primary_unreachable} = Tasks.get_task(task.id)
      assert {:error, :primary_unreachable} = Tasks.toggle_reaction(task.id, "actor-p", emoji)
      assert {:error, :primary_unreachable} = Tasks.reaction_counts("actor-p")
      assert {:error, :primary_unreachable} = Tasks.get_counter()
      assert {:error, :primary_unreachable} = Tasks.adjust_counter(1)
      assert {:error, :primary_unreachable} = Tasks.fetch_board_snapshot("actor-p")

      assert_raise RuntimeError, "Primary database unreachable", fn ->
        Tasks.get_task!(task.id)
      end
    end

    :persistent_term.erase(:phx_cluster_primary)
    assert [%Task{title: "Before partition"}] = Tasks.list_tasks()
  end

  test "stale delete raises Ecto.StaleEntryError" do
    assert {:ok, task} = Tasks.create_task(%{title: "Delete twice"})
    assert {:ok, _} = Tasks.delete_task(task)

    assert_raise Ecto.StaleEntryError, fn ->
      Tasks.delete_task(task)
    end
  end

  test "seeds.exs is idempotent and raises cleanly on partition error" do
    seeds_path = Path.expand("../../priv/repo/seeds.exs", __DIR__)
    Code.eval_file(seeds_path)
    assert length(Tasks.list_tasks()) == 3

    Code.eval_file(seeds_path)
    assert length(Tasks.list_tasks()) == 3

    :persistent_term.put(:phx_cluster_primary, :pending)

    assert_raise RuntimeError, ~r/Failed to seed Demo\.Tasks/, fn ->
      Code.eval_file(seeds_path)
    end
  end
end
