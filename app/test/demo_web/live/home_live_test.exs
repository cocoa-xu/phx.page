defmodule DemoWeb.HomeLiveTest do
  use DemoWeb.ConnCase, async: false

  alias Demo.Tasks

  test "GET / assigns reaction_actor session UUID and renders Task Board with mobile anti-zoom rules", %{
    conn: conn
  } do
    conn = get(conn, "/")
    html = html_response(conn, 200)

    assert is_binary(get_session(conn, :reaction_actor))
    assert html =~ "Task Board"
    assert html =~ ~s(id="task-form")
    assert html =~ ~s(phx-debounce="200")
    assert html =~ ~s(phx-click="inc")
    assert html =~ "text-base sm:text-sm pointer-coarse:text-base"
    assert html =~ ~s(name="viewport" content="width=device-width, initial-scale=1")
    refute html =~ "maximum-scale=1"
    refute html =~ "user-scalable=no"
  end

  test "supports creating, validating, filtering, cycling, reacting to, and deleting tasks plus counter updates", %{
    conn: conn
  } do
    {:ok, view, html} = live(conn, "/")
    assert html =~ "Task Board"
    assert html =~ "No tasks in this view."

    # Shared counter inc / dec
    view |> element(~s(button[phx-click="inc"])) |> render_click()
    assert Tasks.get_counter() == 1
    view |> element(~s(button[phx-click="dec"])) |> render_click()
    assert Tasks.get_counter() == 0

    # Priority dropdown toggle / select / close
    view |> element(~s(button[phx-click="toggle_priority"])) |> render_click()
    assert render(view) =~ ~s(role="listbox")
    view |> element(~s(button[phx-click="select_priority"][phx-value-priority="high"])) |> render_click()
    refute render(view) =~ ~s(role="listbox")

    # Validate change event works cleanly
    view |> form("#task-form", task: %{title: "Draft"}) |> render_change()

    # Ignore blank task submissions
    view |> form("#task-form", task: %{title: "   "}) |> render_submit()
    assert Tasks.list_tasks() == []

    # Reject titles over 200 characters with a flash error
    view |> form("#task-form", task: %{title: String.duplicate("x", 201)}) |> render_submit()
    assert Tasks.list_tasks() == []
    assert render(view) =~ "Task title must be 1 to 200 characters."

    # Add two tasks (1st with high, 2nd after switching priority back to normal)
    view |> form("#task-form", task: %{title: "Ship Wave 7"}) |> render_submit()
    view |> element(~s(button[phx-click="toggle_priority"])) |> render_click()
    view |> element(~s(button[phx-click="select_priority"][phx-value-priority="normal"])) |> render_click()
    view |> form("#task-form", task: %{title: "Verify Staging"}) |> render_submit()
    [t2, t1] = Tasks.list_tasks()
    assert t1.title == "Ship Wave 7"
    assert t1.priority == "high"
    assert t2.title == "Verify Staging"

    # Cycle t1 status from todo -> doing (sync LiveView mailbox after component send/2)
    view |> element("#task-#{t1.id} button[phx-click=\"cycle\"]") |> render_click()
    assert render(view) =~ "doing"
    assert Tasks.get_task!(t1.id).status == "doing"

    # Filter by valid status and reject invalid filter status
    view |> element(~s(button[phx-click="filter"][phx-value-status="doing"])) |> render_click()
    filtered_html = render(view)
    assert filtered_html =~ "Ship Wave 7"
    refute filtered_html =~ "Verify Staging"
    assert filtered_html =~ "1 / 2"

    render_click(view, "filter", %{"status" => "invalid_status"})
    assert render(view) =~ "1 / 2"

    view |> element(~s(button[phx-click="filter"][phx-value-status="all"])) |> render_click()
    assert render(view) =~ "2 / 2"

    # Toggle reaction via picker
    view |> element("#react-#{t1.id}") |> render_click()
    assert render(view) =~ ~s(aria-label="Choose a reaction")
    [{emoji, label} | _] = Tasks.reactions()
    view |> element(~s(#picker-#{t1.id} button[aria-label="#{label}"])) |> render_click()
    reacted_html = render(view)
    assert reacted_html =~ emoji
    assert reacted_html =~ ~s(aria-label="#{label}, 1")

    # Delete task
    view |> element("#task-#{t2.id} button[phx-click=\"delete\"]") |> render_click()
    refute render(view) =~ "Verify Staging"
    assert Tasks.get_task(t2.id) == nil
  end

  test "syncs tasks, reactions, and counter across two connected LiveViews", %{conn: conn} do
    {:ok, view_a, _} = live(conn, "/")
    {:ok, view_b, _} = live(conn, "/")

    view_a |> form("#task-form", task: %{title: "Realtime sync task"}) |> render_submit()
    assert render(view_b) =~ "Realtime sync task"

    view_a |> element(~s(button[phx-click="inc"])) |> render_click()
    assert Tasks.get_counter() == 1
    assert render(view_b) =~ "1"
  end

  test "handles primary partition read-only banner, stale retry tokens, and manual retry recovery", %{
    conn: conn
  } do
    assert {:ok, _task} = Tasks.create_task(%{title: "Existing task"})
    :persistent_term.put(:phx_cluster_primary, :pending)

    {:ok, view, html} = live(conn, "/")
    assert html =~ "Primary database unreachable. Showing last synced view (read-only until reconnected)."
    assert has_element?(view, ~s(button[phx-click="retry_connection"]))
    assert has_element?(view, ~s(input[name="task[title]"][disabled]))
    assert has_element?(view, ~s(button[phx-click="toggle_priority"][disabled]))

    # Stale retry tokens and unexpected messages must be ignored cleanly
    send(view.pid, {:reconcile_retry, make_ref()})
    send(view.pid, :unexpected_info_message)
    assert render(view) =~ "Primary database unreachable."

    # Recover primary and click Retry
    :persistent_term.erase(:phx_cluster_primary)
    view |> element(~s(button[phx-click="retry_connection"])) |> render_click()
    recovered_html = render(view)
    refute recovered_html =~ "Primary database unreachable."
    assert recovered_html =~ "Existing task"
  end
end
