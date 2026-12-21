defmodule DemoWeb.TaskCardComponent do
  use DemoWeb, :live_component

  alias Demo.Tasks

  @impl true
  def mount(socket) do
    {:ok,
     socket
     |> assign(:picker_open, false)
     |> assign(:read_only, false)
     |> assign(:reactions, %{})}
  end

  @impl true
  def update(assigns, socket) do
    socket = assign(socket, assigns)
    read_only = Map.get(socket.assigns, :read_only) == true

    reactions =
      case Map.get(socket.assigns, :reactions) do
        map when is_map(map) -> map
        _ -> %{}
      end

    socket =
      socket
      |> assign(:read_only, read_only)
      |> assign(:reactions, reactions)

    socket =
      if read_only do
        assign(socket, :picker_open, false)
      else
        socket
      end

    {:ok, socket}
  end

  @impl true
  def render(assigns) do
    ~H"""
    <div
      id={"task-#{@task.id}"}
      class="group rounded-lg border border-white/[0.07] bg-[#0f0f13] px-3.5 py-3 transition hover:border-white/[0.14] hover:bg-[#121217]"
    >
      <div class="relative flex items-center justify-between gap-3">
        <div class="flex items-center gap-3 min-w-0">
          <button
            type="button"
            disabled={@read_only}
            phx-click="cycle"
            phx-value-id={@task.id}
            phx-target={@myself}
            title="Cycle status"
            class={[
              "inline-flex items-center gap-1.5 shrink-0 rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize cursor-pointer transition disabled:opacity-50 disabled:cursor-not-allowed",
              status_class(@task.status)
            ]}
          >
            <span class={["h-1.5 w-1.5 rounded-full shrink-0", status_dot(@task.status)]}></span>
            <span>{@task.status}</span>
          </button>
          <span class={[
            "min-w-0 text-sm leading-snug line-clamp-2 sm:truncate transition",
            @task.status == "done" && "line-through text-zinc-500",
            @task.status != "done" && "text-zinc-200"
          ]}>
            {@task.title}
          </span>
        </div>

        <div class="flex items-center gap-2 shrink-0">
          <span
            class="inline-flex items-center gap-1.5 sm:mr-2 text-[11px] text-zinc-500 capitalize"
            title={"Priority #{@task.priority}"}
          >
            <span class={["h-1.5 w-1.5 rounded-full shrink-0", priority_dot(@task.priority)]}></span>
            <span class="max-sm:sr-only">{@task.priority}</span>
          </span>
          <div phx-click-away={@picker_open && "close_picker"} phx-target={@myself}>
            <button
              id={"react-#{@task.id}"}
              type="button"
              disabled={@read_only}
              phx-click="toggle_picker"
              phx-target={@myself}
              aria-label={"Add reaction to #{@task.title}"}
              aria-expanded={to_string(@picker_open)}
              aria-controls={@picker_open && "picker-#{@task.id}"}
              title="Add reaction"
              class="flex h-7 items-center justify-center gap-1.5 rounded-full border border-white/10 bg-white/[0.03] px-1.5 sm:px-2.5 text-xs font-medium text-zinc-400 transition cursor-pointer hover:border-white/20 hover:bg-white/[0.07] hover:text-zinc-100 aria-expanded:border-sky-400/40 aria-expanded:bg-sky-400/10 aria-expanded:text-sky-300 disabled:opacity-50 disabled:cursor-not-allowed"
            >
              <svg
                class="size-4"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                aria-hidden="true"
              >
                <path d="M14 2.2A10 10 0 1 0 21.8 10M19 2v6m-3-3h6M8 14a5 5 0 0 0 8 0" />
                <path d="M9 10h.01M15 10h.01" stroke-width="2.5" />
              </svg>
              <span class="hidden sm:inline">React</span>
            </button>
            <div
              :if={@picker_open and not @read_only}
              id={"picker-#{@task.id}"}
              role="group"
              aria-label="Choose a reaction"
              phx-window-keydown={JS.push("close_picker", target: @myself) |> JS.focus(to: "#react-#{@task.id}")}
              phx-key="Escape"
              class="absolute bottom-full right-0 mb-2 z-20 grid grid-cols-4 min-[400px]:grid-cols-8 gap-0.5 rounded-2xl border border-white/[0.14] bg-[#1b1b22] p-1.5 shadow-[0_8px_24px_rgba(0,0,0,0.55)]"
            >
              <button
                :for={{emoji, name} <- Tasks.reactions()}
                type="button"
                phx-click={JS.push("react", target: @myself) |> JS.focus(to: "#react-#{@task.id}")}
                phx-value-emoji={emoji}
                aria-pressed={to_string(@reactions[emoji][:mine?] == true)}
                aria-label={name}
                title={name}
                class="flex size-9 items-center justify-center rounded-xl text-xl cursor-pointer transition hover:bg-white/10 hover:scale-110 focus-visible:bg-white/10 aria-pressed:bg-sky-400/15 aria-pressed:ring-1 aria-pressed:ring-inset aria-pressed:ring-sky-400/40"
              >
                {emoji}
              </button>
            </div>
          </div>
          <button
            type="button"
            disabled={@read_only}
            phx-click="delete"
            phx-value-id={@task.id}
            phx-target={@myself}
            aria-label="Delete task"
            title="Delete task"
            class="flex h-7 w-7 items-center justify-center rounded-md text-zinc-500 hover:bg-rose-500/10 hover:text-rose-400 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <svg
              class="h-3.5 w-3.5"
              viewBox="0 0 16 16"
              fill="none"
              stroke="currentColor"
              stroke-width="1.6"
              stroke-linecap="round"
              aria-hidden="true"
            >
              <path d="M4.5 4.5l7 7M11.5 4.5l-7 7" />
            </svg>
          </button>
        </div>
      </div>

      <div :if={map_size(@reactions) > 0} class="mt-2 flex flex-wrap gap-1.5" role="group" aria-label="Reactions">
        <%= for {emoji, name} <- Tasks.reactions(), reaction = @reactions[emoji] do %>
          <button
            type="button"
            disabled={@read_only}
            phx-click="react"
            phx-target={@myself}
            phx-value-emoji={emoji}
            aria-pressed={to_string(reaction.mine?)}
            aria-label={"#{name}, #{reaction.count}"}
            title={if reaction.mine?, do: "Remove your #{name} reaction", else: "React with #{name}"}
            class="inline-flex h-7 items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.03] px-2.5 text-xs font-medium tabular-nums text-zinc-300 cursor-pointer transition hover:bg-white/[0.08] aria-pressed:border-sky-400/40 aria-pressed:bg-sky-400/10 aria-pressed:text-sky-300 aria-pressed:hover:bg-sky-400/20 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <span class="text-sm">{emoji}</span>
            <span>{reaction.count}</span>
          </button>
        <% end %>
      </div>
    </div>
    """
  end

  @impl true
  def handle_event("toggle_picker", _params, socket) do
    if socket.assigns.read_only do
      {:noreply, assign(socket, :picker_open, false)}
    else
      {:noreply, update(socket, :picker_open, &(!&1))}
    end
  end

  def handle_event("close_picker", _params, socket) do
    {:noreply, assign(socket, :picker_open, false)}
  end

  def handle_event("react", %{"emoji" => emoji}, socket) do
    if socket.assigns.read_only do
      {:noreply, assign(socket, :picker_open, false)}
    else
      send(self(), {:toggle_reaction, socket.assigns.task.id, emoji})
      {:noreply, assign(socket, :picker_open, false)}
    end
  end

  def handle_event("cycle", %{"id" => id}, socket) do
    if not socket.assigns.read_only do
      send(self(), {:cycle_task, String.to_integer(id)})
    end

    {:noreply, socket}
  end

  def handle_event("delete", %{"id" => id}, socket) do
    if not socket.assigns.read_only do
      send(self(), {:delete_task, String.to_integer(id)})
    end

    {:noreply, socket}
  end

  defp status_class("todo"),
    do: "border-white/[0.08] bg-white/[0.04] text-zinc-300 hover:bg-white/[0.08]"

  defp status_class("doing"),
    do: "border-amber-400/20 bg-amber-400/10 text-amber-300 hover:bg-amber-400/15"

  defp status_class("done"),
    do: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300 hover:bg-emerald-400/15"

  defp status_class(_),
    do: "border-white/[0.08] bg-white/[0.04] text-zinc-300 hover:bg-white/[0.08]"

  defp status_dot("todo"), do: "bg-zinc-400"
  defp status_dot("doing"), do: "bg-amber-400"
  defp status_dot("done"), do: "bg-emerald-400"
  defp status_dot(_), do: "bg-zinc-400"

  defp priority_dot("high"), do: "bg-[#ff6166]"
  defp priority_dot("normal"), do: "bg-[#52a8ff]"
  defp priority_dot(_), do: "bg-[#71717a]"
end
