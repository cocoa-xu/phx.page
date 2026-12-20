defmodule DemoWeb.TaskCardComponent do
  use DemoWeb, :live_component

  @impl true
  def render(assigns) do
    ~H"""
    <div
      id={"task-#{@task.id}"}
      class="group flex items-center justify-between gap-3 rounded-lg border border-white/[0.07] bg-[#0f0f13] px-3.5 py-3 transition hover:border-white/[0.14] hover:bg-[#121217]"
    >
      <div class="flex items-center gap-3 min-w-0">
        <button
          type="button"
          phx-click="cycle"
          phx-value-id={@task.id}
          phx-target={@myself}
          title="Cycle status"
          class={[
            "inline-flex items-center gap-1.5 shrink-0 rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize cursor-pointer transition",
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
        <span class="inline-flex items-center gap-1.5 text-[11px] text-zinc-500 capitalize">
          <span class={["h-1.5 w-1.5 rounded-full shrink-0", priority_dot(@task.priority)]}></span>
          <span>{@task.priority}</span>
        </span>
        <button
          type="button"
          phx-click="delete"
          phx-value-id={@task.id}
          phx-target={@myself}
          aria-label="Delete task"
          title="Delete task"
          class="flex h-7 w-7 items-center justify-center rounded-md text-zinc-500 hover:bg-rose-500/10 hover:text-rose-400 transition cursor-pointer"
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
    """
  end

  @impl true
  def handle_event("cycle", %{"id" => id}, socket) do
    send(self(), {:cycle_task, String.to_integer(id)})
    {:noreply, socket}
  end

  @impl true
  def handle_event("delete", %{"id" => id}, socket) do
    send(self(), {:delete_task, String.to_integer(id)})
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
