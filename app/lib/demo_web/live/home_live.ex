defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  alias Demo.BoardState
  alias Demo.Tasks
  alias Demo.Tasks.Task

  @priorities Task.priorities()
  @filter_statuses ["all" | Task.statuses()]

  @impl true
  def mount(_params, session, socket) do
    actor_id =
      case Map.get(session, "reaction_actor") do
        id when is_binary(id) and id != "" -> id
        _ -> "anon-#{System.unique_integer([:positive])}"
      end

    online =
      if connected?(socket) do
        BoardState.subscribe()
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
     |> assign(:priority, "normal")
     |> assign(:priority_open, false)
     |> assign(:priorities, @priorities)
     |> assign(:filter_statuses, @filter_statuses)
     |> assign(:form, build_task_form("", "normal"))
     |> assign(:counter, counter)
     |> assign(:online, online)
     |> assign(:reconcile_retry_timer, nil)
     |> assign_filtered_tasks()
     |> set_partition_state(db_partitioned)}
  end

  @impl true
  def render(assigns) do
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

        <.counter_controls counter={@counter} disabled={@db_partitioned} />
      </header>

      <.partition_banner show={@db_partitioned} />

      <.form
        for={@form}
        id="task-form"
        phx-submit="add_task"
        phx-change="validate"
        class="flex flex-col sm:flex-row gap-2"
      >
        <input
          type="text"
          id={@form[:title].id}
          name={@form[:title].name}
          value={@form[:title].value}
          phx-debounce="200"
          disabled={@db_partitioned}
          placeholder="Add a task..."
          autocomplete="off"
          class="w-full sm:flex-1 h-10 rounded-lg border border-white/[0.09] bg-[#111115] px-3.5 text-base sm:text-sm pointer-coarse:text-base text-zinc-100 placeholder-zinc-500 focus:border-white/[0.24] focus:bg-[#141419] focus:outline-none transition disabled:opacity-50 disabled:cursor-not-allowed"
        />
        <input type="hidden" name={@form[:priority].name} value={@priority} />

        <div class="flex items-center gap-2 shrink-0">
          <.priority_picker
            priority={@priority}
            priorities={@priorities}
            open={@priority_open}
            disabled={@db_partitioned}
          />

          <button
            type="submit"
            disabled={@db_partitioned}
            class="h-10 rounded-lg bg-zinc-100 px-4 text-sm font-medium text-zinc-950 hover:bg-white active:bg-zinc-200 transition cursor-pointer shrink-0 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            Add Task
          </button>
        </div>
      </.form>

      <.status_filter_bar
        filter={@filter}
        statuses={@filter_statuses}
        filtered_count={length(@filtered_tasks)}
        total_count={length(@tasks)}
      />

      <section class="space-y-2">
        <.live_component
          :for={task <- @filtered_tasks}
          module={DemoWeb.TaskCardComponent}
          id={"card-#{task.id}"}
          task={task}
          reactions={Map.get(@reaction_counts, task.id, %{})}
          read_only={@db_partitioned}
        />
        <div
          :if={@filtered_tasks == []}
          class="rounded-lg border border-dashed border-white/[0.08] bg-[#0f0f13]/50 py-10 text-center text-sm text-zinc-500"
        >
          No tasks in this view.
        </div>
      </section>
    </div>
    """
  end

  @impl true
  def handle_event("retry_connection", _params, socket) do
    {:noreply, refresh_snapshot(socket)}
  end

  @impl true
  def handle_event("inc", _params, socket), do: adjust_counter(socket, 1)

  @impl true
  def handle_event("dec", _params, socket), do: adjust_counter(socket, -1)

  @impl true
  def handle_event("filter", %{"status" => status}, socket) when status in @filter_statuses do
    {:noreply, socket |> assign(:filter, status) |> assign_filtered_tasks()}
  end

  @impl true
  def handle_event("filter", _params, socket) do
    {:noreply, socket}
  end

  @impl true
  def handle_event("validate", %{"task" => %{"title" => title}}, socket) do
    {:noreply, assign(socket, :form, build_task_form(title, socket.assigns.priority))}
  end

  @impl true
  def handle_event("validate", _params, socket) do
    {:noreply, socket}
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
    current_title = socket.assigns.form[:title].value || ""

    {:noreply,
     socket
     |> assign(:priority, priority)
     |> assign(:priority_open, false)
     |> assign(:form, build_task_form(current_title, priority))}
  end

  @impl true
  def handle_event("select_priority", _params, socket) do
    {:noreply, assign(socket, :priority_open, false)}
  end

  @impl true
  def handle_event("add_task", %{"task" => params}, socket) do
    title = params |> Map.get("title", "") |> to_string() |> String.trim()
    priority = Map.get(params, "priority", socket.assigns.priority)

    if title == "" do
      {:noreply, assign(socket, :priority_open, false)}
    else
      case Tasks.create_task(%{title: title, priority: priority}) do
        {:ok, task} ->
          BoardState.broadcast_from(self(), :tasks_updated)

          socket =
            socket
            |> assign(:form, build_task_form("", socket.assigns.priority))
            |> assign(:priority_open, false)

          socket =
            if socket.assigns.db_partitioned do
              refresh_snapshot(socket)
            else
              socket
              |> assign(:tasks, [task | socket.assigns.tasks])
              |> assign_filtered_tasks()
            end

          {:noreply, socket}

        {:error, :primary_unreachable} ->
          {:noreply,
           socket
           |> assign(:priority_open, false)
           |> set_partition_state(true)}

        {:error, %Ecto.Changeset{} = changeset} ->
          {:noreply,
           socket
           |> assign(:priority_open, false)
           |> assign(:form, to_form(Map.put(changeset, :action, :insert)))
           |> put_flash(:error, "Task title must be 1 to 200 characters.")}
      end
    end
  end

  @impl true
  def handle_event("add_task", _params, socket) do
    {:noreply, assign(socket, :priority_open, false)}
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
        BoardState.broadcast_from(self(), :reactions_updated)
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
  def handle_info({:cycle_task, id}, socket) when is_integer(id) do
    case Tasks.cycle_status_by_id(id) do
      {:ok, updated_task} ->
        BoardState.broadcast_from(self(), :tasks_updated)

        socket =
          if socket.assigns.db_partitioned do
            refresh_snapshot(socket)
          else
            tasks =
              Enum.map(socket.assigns.tasks, fn task ->
                if task.id == updated_task.id, do: updated_task, else: task
              end)

            socket
            |> assign(:tasks, tasks)
            |> assign_filtered_tasks()
          end

        {:noreply, socket}

      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      _ ->
        {:noreply, refresh_tasks(socket)}
    end
  end

  @impl true
  def handle_info({:delete_task, id}, socket) when is_integer(id) do
    case Tasks.delete_task_by_id(id) do
      :ok ->
        BoardState.broadcast_from(self(), :tasks_updated)
        BoardState.broadcast_from(self(), :reactions_updated)

        socket =
          if socket.assigns.db_partitioned do
            refresh_snapshot(socket)
          else
            tasks = Enum.reject(socket.assigns.tasks, &(&1.id == id))
            reactions = Map.delete(socket.assigns.reaction_counts, id)

            socket
            |> assign(:tasks, tasks)
            |> assign(:reaction_counts, reactions)
            |> assign_filtered_tasks()
          end

        {:noreply, socket}

      {:error, :primary_unreachable} ->
        {:noreply, set_partition_state(socket, true)}

      _ ->
        {:noreply, socket |> refresh_tasks() |> refresh_reactions()}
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

  defp adjust_counter(socket, delta) do
    case BoardState.adjust_counter(delta) do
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

  defp build_task_form(title, priority) do
    Tasks.change_task(%Task{}, %{title: title, priority: priority})
    |> to_form()
  end

  defp assign_filtered_tasks(socket) do
    filtered =
      case socket.assigns.filter do
        "all" -> socket.assigns.tasks
        status -> Enum.filter(socket.assigns.tasks, &(&1.status == status))
      end

    assign(socket, :filtered_tasks, filtered)
  end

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
        |> assign_filtered_tasks()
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
          |> assign_filtered_tasks()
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
end
