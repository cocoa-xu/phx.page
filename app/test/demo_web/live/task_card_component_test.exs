defmodule DemoWeb.TaskCardComponentTest do
  use DemoWeb.ConnCase, async: false

  alias Demo.Tasks
  alias Demo.Tasks.Task
  alias DemoWeb.TaskCardComponent

  test "renders task status, title, priority, and reaction badges without client phx-value-id" do
    task = %Task{id: 42, title: "Write tests", status: "done", priority: "high"}
    [{emoji, label} | _] = Tasks.reactions()

    html =
      render_component(TaskCardComponent,
        id: "card-42",
        task: task,
        reactions: %{emoji => %{count: 3, mine?: true}},
        read_only: false
      )

    assert html =~ ~s(id="task-42")
    assert html =~ "Write tests"
    assert html =~ "line-through"
    assert html =~ "high"
    assert html =~ ~s(aria-label="#{label}, 3")
    assert html =~ ~s(aria-pressed="true")
    refute html =~ "phx-value-id"
  end

  test "coerces nil reactions and disables interactive controls when read_only is true" do
    task = %Task{id: 7, title: "Readonly item", status: "todo", priority: "normal"}

    html =
      render_component(TaskCardComponent,
        id: "card-7",
        task: task,
        reactions: nil,
        read_only: true
      )

    assert html =~ "Readonly item"
    assert html =~ ~s(id="react-7")
    assert html =~ "disabled"
    refute html =~ ~s(aria-label="Choose a reaction")
  end

  test "partial update/2 preserves existing assigns and closes open picker on read_only" do
    task = %Task{id: 9, title: "Partial update", status: "todo", priority: "low"}
    {:ok, socket} = TaskCardComponent.mount(%Phoenix.LiveView.Socket{})

    {:ok, socket} =
      TaskCardComponent.update(
        %{id: "card-9", task: task, reactions: %{"🚀" => %{count: 1, mine?: true}}, read_only: false},
        socket
      )

    socket = %{socket | assigns: Map.put(socket.assigns, :picker_open, true)}

    {:ok, updated} = TaskCardComponent.update(%{read_only: true}, socket)
    assert updated.assigns.task.id == 9
    assert updated.assigns.reactions == %{"🚀" => %{count: 1, mine?: true}}
    assert updated.assigns.picker_open == false
  end

  test "P1 regression: cycle and delete ignore tampered or non-integer client id payloads" do
    task = %Task{id: 99, title: "Protected task", status: "todo", priority: "normal"}
    {:ok, socket} = TaskCardComponent.mount(%Phoenix.LiveView.Socket{})

    {:ok, socket} =
      TaskCardComponent.update(
        %{id: "card-99", task: task, reactions: %{}, read_only: false},
        socket
      )

    assert {:noreply, _} = TaskCardComponent.handle_event("cycle", %{"id" => "not-an-integer"}, socket)
    assert_received {:cycle_task, 99}

    assert {:noreply, _} = TaskCardComponent.handle_event("cycle", %{"id" => "1"}, socket)
    assert_received {:cycle_task, 99}

    assert {:noreply, _} = TaskCardComponent.handle_event("delete", %{"id" => "evil-payload"}, socket)
    assert_received {:delete_task, 99}

    assert {:noreply, _} = TaskCardComponent.handle_event("delete", %{}, socket)
    assert_received {:delete_task, 99}
  end
end
