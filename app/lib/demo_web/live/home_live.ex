defmodule DemoWeb.HomeLive do
  use DemoWeb, :live_view

  alias Demo.BoardState
  alias Demo.Tasks

  @topic "board"
  @priorities ["low", "normal", "high"]

  @impl true
  def mount(_params, _session, socket) do
    %{counter: counter, online: online} =
      if connected?(socket) do
        Phoenix.PubSub.subscribe(Demo.PubSub, @topic)
        BoardState.join(self())
      else
        state = BoardState.get_state()
        %{state | online: max(state.online, 1)}
      end

    {:ok,
     socket
     |> assign(:tasks, Tasks.list_tasks())
     |> assign(:filter, "all")
     |> assign(:title, "")
     |> assign(:priority, "normal")
     |> assign(:priority_open, false)
     |> assign(:counter, counter)
     |> assign(:online, online)}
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
            phx-click="dec"
            aria-label="Decrement counter"
            class="flex h-7 w-7 items-center justify-center rounded-md text-sm font-medium text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100 active:bg-white/[0.12] transition cursor-pointer"
          >
            &minus;
          </button>
          <span class="min-w-[2rem] px-1 text-center font-mono text-xs font-medium text-zinc-100 tabular-nums">
            {@counter}
          </span>
          <button
            type="button"
            phx-click="inc"
            aria-label="Increment counter"
            class="flex h-7 w-7 items-center justify-center rounded-md text-sm font-medium text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100 active:bg-white/[0.12] transition cursor-pointer"
          >
            +
          </button>
        </div>
      </header>

      <form phx-submit="add_task" phx-change="update_title" class="flex flex-col sm:flex-row gap-2">
        <input
          type="text"
          name="title"
          value={@title}
          placeholder="Add a task..."
          autocomplete="off"
          class="w-full sm:flex-1 h-10 rounded-lg border border-white/[0.09] bg-[#111115] px-3.5 text-base sm:text-sm pointer-coarse:text-base text-zinc-100 placeholder-zinc-500 focus:border-white/[0.24] focus:bg-[#141419] focus:outline-none transition"
        />
        <input type="hidden" name="priority" value={@priority} />

        <div class="flex items-center gap-2 shrink-0">
          <div
            class="relative flex-1 sm:flex-none"
            phx-click-away={@priority_open && "close_priority"}
          >
            <button
              type="button"
              phx-click="toggle_priority"
              aria-haspopup="listbox"
              aria-expanded={to_string(@priority_open)}
              aria-label="Task priority"
              class="w-full sm:w-auto min-w-[116px] h-10 px-3 rounded-lg border border-white/[0.09] bg-[#111115] hover:border-white/[0.18] hover:bg-[#141419] text-sm text-zinc-200 inline-flex items-center justify-between gap-3 transition cursor-pointer"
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
            class="h-10 rounded-lg bg-zinc-100 px-4 text-sm font-medium text-zinc-950 hover:bg-white active:bg-zinc-200 transition cursor-pointer shrink-0"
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
          <.live_component module={DemoWeb.TaskCardComponent} id={"card-#{task.id}"} task={task} />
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
  def handle_event("inc", _params, socket) do
    new_val = BoardState.adjust_counter(1)
    {:noreply, assign(socket, :counter, new_val)}
  end

  @impl true
  def handle_event("dec", _params, socket) do
    new_val = BoardState.adjust_counter(-1)
    {:noreply, assign(socket, :counter, new_val)}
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
    {:noreply, update(socket, :priority_open, &(!&1))}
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
           |> assign(:tasks, Tasks.list_tasks())
           |> assign(:title, "")
           |> assign(:priority_open, false)}

        {:error, _changeset} ->
          {:noreply, assign(socket, :priority_open, false)}
      end
    end
  end

  @impl true
  def handle_info({:cycle_task, id}, socket) do
    case Tasks.get_task(id) do
      nil ->
        {:noreply, assign(socket, :tasks, Tasks.list_tasks())}

      task ->
        try do
          {:ok, _} = Tasks.cycle_status(task)
          Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :tasks_updated)
        rescue
          Ecto.StaleEntryError -> :ok
        end

        {:noreply, assign(socket, :tasks, Tasks.list_tasks())}
    end
  end

  @impl true
  def handle_info({:delete_task, id}, socket) do
    case Tasks.get_task(id) do
      nil ->
        {:noreply, assign(socket, :tasks, Tasks.list_tasks())}

      task ->
        try do
          {:ok, _} = Tasks.delete_task(task)
          Phoenix.PubSub.broadcast(Demo.PubSub, @topic, :tasks_updated)
        rescue
          Ecto.StaleEntryError -> :ok
        end

        {:noreply, assign(socket, :tasks, Tasks.list_tasks())}
    end
  end

  @impl true
  def handle_info(:tasks_updated, socket) do
    {:noreply, assign(socket, :tasks, Tasks.list_tasks())}
  end

  @impl true
  def handle_info({:counter_updated, counter}, socket) do
    {:noreply, assign(socket, :counter, counter)}
  end

  @impl true
  def handle_info({:online_updated, online}, socket) do
    {:noreply, assign(socket, :online, online)}
  end

  defp priority_dot_class("high"), do: "bg-[#ff6166]"
  defp priority_dot_class("normal"), do: "bg-[#52a8ff]"
  defp priority_dot_class(_), do: "bg-[#71717a]"
end
