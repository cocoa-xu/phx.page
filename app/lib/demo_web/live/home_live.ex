defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  alias Demo.BoardState
  alias Demo.Tasks

  @topic "board"
  @priorities ["low", "normal", "high"]

  @impl true
  def mount(_params, session, socket) do
    actor_id =
      case Map.get(session, "reaction_actor") do
        id when is_binary(id) and id != "" -> id
        _ -> "anon-#{System.unique_integer([:positive])}"
      end

    online =
      if connected?(socket) do
        Phoenix.PubSub.subscribe(Demo.PubSub, @topic)
        BoardState.join_presence(self())
      else
        max(BoardState.online_count(), 1)
      end

    {tasks, reaction_counts, counter, db_partitioned} =
      case Tasks.fetch_board_snapshot(actor_id) do
        {:ok, %{tasks: tasks, reaction_counts: reaction_counts, counter: counter}} ->
          {tasks, reaction_counts, counter, false}

        {:error, :primary_unreachable} ->
          {[], %{}, 0, true}
      end

    {:ok,
     socket
     |> assign(:tasks, tasks)
     |> assign(:actor_id, actor_id)
     |> assign(:reaction_counts, reaction_counts)
     |> assign(:filter, "all")
     |> assign(:title, "")
     |> assign(:priority, "normal")
     |> assign(:priority_open, false)
     |> assign(:counter, counter)
     |> assign(:online, online)
     |> assign(:reconcile_retry_timer, nil)
     |> set_partition_state(db_partitioned)}
  end

  @impl true
  def render(assigns) do
    filtered =
      case assigns.filter do
        "all" -> assigns.tasks
        status -> Enum.filter(assigns.tasks, &(&1.status == status))
      end

    assigns =
      assigns
      |> assign(:filtered_tasks, filtered)
      |> assign(:priorities, @priorities)

    ~H"""
    <div class="space-y-6">
      <header class="flex items-center justify-between gap-3 border-b border-white/[0.08] pb-5">
        <div class="flex items-center gap-2.5 min-w-0">
          <h1 class="text-xl sm:text-2xl font-semibold tracking-tight text-zinc-100 truncate">
            Task Board
          </h1>
          <span class="inline-flex items-center gap-1.5 rounded-full border border-white/[0.08] bg-[#111115] px-2 py-0.5 text-[11px] font-medium text-zinc-400 tabular-nums whitespace-nowrap shrink-0">
            <span class="h-1.5 w-1.5 rounded-full bg-emerald-400"></span>
            <span>{@online} live</span>
          </span>
        </div>

        <div
          class="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#111115] p-1 shrink-0"
          aria-label="Shared counter"
        >
          <button
            type="button"
            disabled={@db_partitioned}
            phx-click="dec"
            aria-label="Decrement counter"
            class="flex h-7 w-7 items-center justify-center rounded-md text-sm font-medium text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100 active:bg-white/[0.12] transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            &minus;
          </button>
          <span class="min-w-[2rem] px-1 text-center font-mono text-xs font-medium text-zinc-100 tabular-nums">
            {@counter}
          </span>
          <button
            type="button"
            disabled={@db_partitioned}
            phx-click="inc"
            aria-label="Increment counter"
            class="flex h-7 w-7 items-center justify-center rounded-md text-sm font-medium text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100 active:bg-white/[0.12] transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            +
          </button>
        </div>
      </header>

      <div
        :if={@db_partitioned}
        role="status"
        aria-live="polite"
        class="flex items-center justify-between gap-2.5 rounded-lg border border-amber-400/25 bg-amber-400/10 px-3.5 py-2.5 text-xs text-amber-200"
      >
        <div class="flex items-center gap-2.5 min-w-0">
          <span class="h-1.5 w-1.5 rounded-full bg-amber-400 shrink-0"></span>
          <span>Primary database unreachable. Showing last synced view (read-only until reconnected).</span>
        </div>
        <button
          type="button"
          phx-click="retry_connection"
          class="shrink-0 rounded-md border border-amber-300/30 bg-amber-300/10 px-2.5 py-1 text-[11px] font-medium text-amber-100 hover:bg-amber-300/20 active:bg-amber-300/25 transition cursor-pointer"
        >
          Retry
        </button>
      </div>

      <form phx-submit="add_task" phx-change="update_title" class="flex flex-col sm:flex-row gap-2">
        <input
          type="text"
          name="title"
          value={@title}
          disabled={@db_partitioned}
          placeholder="Add a task..."
          autocomplete="off"
          class="w-full sm:flex-1 h-10 rounded-lg border border-white/[0.09] bg-[#111115] px-3.5 text-base sm:text-sm pointer-coarse:text-base text-zinc-100 placeholder-zinc-500 focus:border-white/[0.24] focus:bg-[#141419] focus:outline-none transition disabled:opacity-50 disabled:cursor-not-allowed"
        />
        <input type="hidden" name="priority" value={@priority} />

        <div class="flex items-center gap-2 shrink-0">
          <div
            class="relative flex-1 sm:flex-none"
            phx-click-away={@priority_open && "close_priority"}
          >
            <button
              type="button"
              disabled={@db_partitioned}
              phx-click="toggle_priority"
              aria-haspopup="listbox"
              aria-expanded={to_string(@priority_open)}
              aria-label="Task priority"
              class="w-full sm:w-auto min-w-[116px] h-10 px-3 rounded-lg border border-white/[0.09] bg-[#111115] hover:border-white/[0.18] hover:bg-[#141419] text-sm text-zinc-200 inline-flex items-center justify-between gap-3 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <span class="inline-flex items-center gap-2">
                <span class={["h-1.5 w-1.5 rounded-full shrink-0", priority_dot_class(@priority)]}>
                </span>
                <span class="capitalize">{@priority}</span>
              </span>
              <svg
                class={[
                  "h-3.5 w-3.5 ml-1 text-zinc-500 transition-transform duration-150 shrink-0",
                  @priority_open && "rotate-180 text-zinc-300"
                ]}
                viewBox="0 0 16 16"
                fill="none"
                stroke="currentColor"
                stroke-width="1.6"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
              >
                <path d="M4 6l4 4 4-4" />
              </svg>
            </button>

            <div
              :if={@priority_open}
              role="listbox"
              aria-label="Select priority"
              phx-window-keydown="close_priority"
              phx-key="Escape"
              class="absolute left-0 sm:right-0 sm:left-auto mt-1.5 w-full sm:w-36 z-30 rounded-lg border border-white/[0.11] bg-[#141418]/95 backdrop-blur-xl p-1 shadow-[0_12px_32px_rgba(0,0,0,0.65)]"
            >
              <%= for opt <- @priorities do %>
                <button
                  type="button"
                  role="option"
                  aria-selected={to_string(@priority == opt)}
                  phx-click="select_priority"
                  phx-value-priority={opt}
                  class={[
                    "w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-sm transition cursor-pointer",
                    @priority == opt && "bg-white/[0.08] text-zinc-100",
                    @priority != opt && "text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-200"
                  ]}
                >
                  <span class="inline-flex items-center gap-2">
                    <span class={["h-1.5 w-1.5 rounded-full shrink-0", priority_dot_class(opt)]}>
                    </span>
                    <span class="capitalize">{opt}</span>
                  </span>
                  <svg
                    :if={@priority == opt}
                    class="h-3.5 w-3.5 text-zinc-300 shrink-0"
                    viewBox="0 0 16 16"
                    fill="none"
                    stroke="currentColor"
                    stroke-width="1.75"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    aria-hidden="true"
                  >
                    <path d="M3.5 8.5l3 3 6-6.5" />
                  </svg>
                </button>
              <% end %>
            </div>
          </div>

          <button
            type="submit"
            disabled={@db_partitioned}
            class="h-10 rounded-lg bg-zinc-100 px-4 text-sm font-medium text-zinc-950 hover:bg-white active:bg-zinc-200 transition cursor-pointer shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Add Task
          </button>
        </div>
      </form>

      <div class="flex items-center justify-between gap-3">
        <div
          class="inline-flex items-center rounded-lg border border-white/[0.07] bg-[#111115] p-0.5"
          role="tablist"
          aria-label="Filter tasks"
        >
          <%= for status <- ["all", "todo", "doing", "done"] do %>
            <button
              type="button"
              role="tab"
              aria-selected={to_string(@filter == status)}
              phx-click="filter"
              phx-value-status={status}
              class={[
                "rounded-md px-2.5 sm:px-3 py-1 text-xs font-medium capitalize cursor-pointer transition",
                @filter == status && "bg-white/[0.10] text-zinc-100",
                @filter != status && "text-zinc-500 hover:text-zinc-300"
              ]}
            >
              {status}
            </button>
          <% end %>
        </div>
        <span class="text-xs text-zinc-500 tabular-nums shrink-0">
          {length(@filtered_tasks)} / {length(@tasks)}
        </span>
      </div>

      <section class="space-y-2">
        <%= for task <- @filtered_tasks do %>
          <.live_component
            module={DemoWeb.TaskCardComponent}
            id={"card-#{task.id}"}
            task={task}
            reactions={Map.get(@reaction_counts, task.id, %{})}
            read_only={@db_partitioned}
          />
        <% end %>
        <%= if @filtered_tasks == [] do %>
          <div class="rounded-lg border border-dashed border-white/[0.08] bg-[#0f0f13]/50 py-10 text-center text-sm text-zinc-500">
            No tasks in this view.
          </div>
        <% end %>
      </section>
    </div>
    """
  end

  @impl true
  def handle_event("retry_connection", _params, socket) do
    {:noreply, refresh_snapshot(socket)}
  end

  @impl true
  def handle_event("inc", _params, socket) do
    case BoardState.adjust_counter(1) do
      {:ok, new_val} ->
        socket = assign(socket, :counter, new_val)

        socket =
          if socket.assigns.db_partitioned do
            refresh_snapshot(socket)
          else
            socket
          end

        {:noreply, socket}

      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      {:error, _} ->
        {:noreply, socket}
    end
  end

  @impl true
  def handle_event("dec", _params, socket) do
    case BoardState.adjust_counter(-1) do
      {:ok, new_val} ->
        socket = assign(socket, :counter, new_val)

        socket =
          if socket.assigns.db_partitioned do
            refresh_snapshot(socket)
          else
            socket
          end

        {:noreply, socket}

      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      {:error, _} ->
        {:noreply, socket}
    end
  end

  @impl true
  def handle_event("filter", %{"status" => status}, socket) do
    {:noreply, assign(socket, :filter, status)}
  end

  @impl true
  def handle_event("update_title", %{"title" => title}, socket) do
    {:noreply, assign(socket, :title, title)}
  end

  @impl true
  def handle_event("toggle_priority", _params, socket) do
    if socket.assigns.db_partitioned do
      {:noreply, assign(socket, :priority_open, false)}
    else
      {:noreply, update(socket, :priority_open, &(!&1))}
    end
  end

  @impl true
  def handle_event("close_priority", _params, socket) do
    {:noreply, assign(socket, :priority_open, false)}
  end

  @impl true
  def handle_event("select_priority", %{"priority" => priority}, socket)
      when priority in @priorities do
    {:noreply,
     socket
     |> assign(:priority, priority)
     |> assign(:priority_open, false)}
  end

  @impl true
  def handle_event("select_priority", _params, socket) do
    {:noreply, assign(socket, :priority_open, false)}
  end

  @impl true
  def handle_event("add_task", %{"title" => title, "priority" => priority}, socket) do
    title = String.trim(title)

    if title == "" do
      {:noreply, assign(socket, :priority_open, false)}
    else
      case Tasks.create_task(%{title: title, priority: priority}) do
        {:ok, _task} ->
          Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :tasks_updated)

          {:noreply,
           socket
           |> assign(:title, "")
           |> assign(:priority_open, false)
           |> refresh_tasks()}

        {:error, :primary_unreachable} ->
          {:noreply,
           socket
           |> assign(:priority_open, false)
           |> set_partition_state(true)}

        {:error, _changeset} ->
          {:noreply, assign(socket, :priority_open, false)}
      end
    end
  end

  @impl true
  def handle_info({:reconcile_retry, token}, socket) do
    case socket.assigns[:reconcile_retry_timer] do
      {_ref, ^token} ->
        socket = assign(socket, :reconcile_retry_timer, nil)

        if socket.assigns.db_partitioned do
          {:noreply, refresh_snapshot(socket)}
        else
          {:noreply, socket}
        end

      _ ->
        {:noreply, socket}
    end
  end

  @impl true
  def handle_info({:toggle_reaction, id, emoji}, socket) do
    case Tasks.toggle_reaction(id, socket.assigns.actor_id, emoji) do
      {:ok, _} ->
        Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :reactions_updated)
        {:noreply, refresh_reactions(socket)}

      {:error, :task_not_found} ->
        {:noreply, refresh_tasks(socket)}

      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      {:error, _} ->
        {:noreply, socket}
    end
  end

  @impl true
  def handle_info(:reactions_updated, socket) do
    {:noreply, refresh_reactions(socket)}
  end

  @impl true
  def handle_info({:cycle_task, id}, socket) do
    case Tasks.get_task(id) do
      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      nil ->
        {:noreply, refresh_tasks(socket)}

      task ->
        result =
          try do
            Tasks.cycle_status(task)
          rescue
            Ecto.StaleEntryError -> :stale
          end

        case result do
          {:ok, _} ->
            Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :tasks_updated)
            {:noreply, refresh_tasks(socket)}

          {:error, :primary_unreachable} ->
            {:noreply, set_partition_state(socket, true)}

          _ ->
            {:noreply, refresh_tasks(socket)}
        end
    end
  end

  @impl true
  def handle_info({:delete_task, id}, socket) do
    case Tasks.get_task(id) do
      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      nil ->
        {:noreply, socket |> refresh_tasks() |> refresh_reactions()}

      task ->
        result =
          try do
            Tasks.delete_task(task)
          rescue
            Ecto.StaleEntryError -> :stale
          end

        case result do
          {:ok, _} ->
            Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :tasks_updated)
            Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :reactions_updated)
            {:noreply, socket |> refresh_tasks() |> refresh_reactions()}

          {:error, :primary_unreachable} ->
            {:noreply, set_partition_state(socket, true)}

          _ ->
            {:noreply, socket |> refresh_tasks() |> refresh_reactions()}
        end
    end
  end

  @impl true
  def handle_info(:board_reconciled, socket) do
    {:noreply, refresh_snapshot(socket)}
  end

  @impl true
  def handle_info(:tasks_updated, socket) do
    {:noreply, refresh_tasks(socket)}
  end

  @impl true
  def handle_info({:counter_updated, counter}, socket) do
    if socket.assigns.db_partitioned do
      {:noreply, socket |> assign(:counter, counter) |> refresh_snapshot()}
    else
      {:noreply, assign(socket, :counter, counter)}
    end
  end

  @impl true
  def handle_info({:online_updated, online}, socket) do
    {:noreply, assign(socket, :online, online)}
  end

  @impl true
  def handle_info(_msg, socket), do: {:noreply, socket}

  defp set_partition_state(socket, true) do
    socket =
      socket
      |> assign(:db_partitioned, true)
      |> assign(:priority_open, false)

    if connected?(socket) and is_nil(socket.assigns[:reconcile_retry_timer]) do
      token = make_ref()
      ref = Process.send_after(self(), {:reconcile_retry, token}, 2_000)
      assign(socket, :reconcile_retry_timer, {ref, token})
    else
      socket
    end
  end

  defp set_partition_state(socket, false) do
    case socket.assigns[:reconcile_retry_timer] do
      {ref, _token} when is_reference(ref) ->
        Process.cancel_timer(ref)

      _ ->
        :ok
    end

    socket
    |> assign(:db_partitioned, false)
    |> assign(:reconcile_retry_timer, nil)
  end

  defp refresh_snapshot(socket) do
    case Tasks.fetch_board_snapshot(socket.assigns.actor_id) do
      {:ok, %{tasks: tasks, reaction_counts: counts, counter: counter}} ->
        socket
        |> assign(:tasks, tasks)
        |> assign(:reaction_counts, counts)
        |> assign(:counter, counter)
        |> set_partition_state(false)

      {:error, :primary_unreachable} ->
        set_partition_state(socket, true)
    end
  end

  defp refresh_tasks(socket) do
    if socket.assigns.db_partitioned do
      refresh_snapshot(socket)
    else
      case Tasks.list_tasks() do
        {:error, :primary_unreachable} ->
          set_partition_state(socket, true)

        tasks when is_list(tasks) ->
          socket
          |> assign(:tasks, tasks)
          |> set_partition_state(false)
      end
    end
  end

  defp refresh_reactions(socket) do
    if socket.assigns.db_partitioned do
      refresh_snapshot(socket)
    else
      case Tasks.reaction_counts(socket.assigns.actor_id) do
        {:error, :primary_unreachable} ->
          set_partition_state(socket, true)

        counts when is_map(counts) ->
          socket
          |> assign(:reaction_counts, counts)
          |> set_partition_state(false)
      end
    end
  end

  defp priority_dot_class("high"), do: "bg-[#ff6166]"
  defp priority_dot_class("normal"), do: "bg-[#52a8ff]"
  defp priority_dot_class(_), do: "bg-[#71717a]"
end
