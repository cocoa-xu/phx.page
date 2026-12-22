defmodule DemoWeb.TaskComponents do
  @moduledoc """
  Reusable function components and shared visual helpers for the Task Board UI.
  """

  use Phoenix.Component

  alias Phoenix.LiveView.JS

  attr :flash, :map, required: true

  def flash_group(assigns) do
    ~H"""
    <div id="flash-group" class="space-y-2 mb-4" aria-live="polite">
      <.flash_banner :if={msg = Phoenix.Flash.get(@flash, :info)} kind={:info} message={msg} />
      <.flash_banner :if={msg = Phoenix.Flash.get(@flash, :error)} kind={:error} message={msg} />
    </div>
    """
  end

  attr :kind, :atom, required: true
  attr :message, :string, required: true

  defp flash_banner(assigns) do
    ~H"""
    <div
      id={"flash-#{@kind}"}
      role="alert"
      phx-click={JS.push("lv:clear-flash", value: %{key: @kind}) |> JS.hide(to: "#flash-#{@kind}")}
      class={[
        "flex items-center justify-between gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs cursor-pointer transition",
        @kind == :info && "border-sky-400/25 bg-sky-400/10 text-sky-200",
        @kind == :error && "border-rose-400/25 bg-rose-400/10 text-rose-200"
      ]}
    >
      <span>{@message}</span>
      <span class="text-[11px] opacity-70">Dismiss</span>
    </div>
    """
  end

  attr :counter, :integer, required: true
  attr :disabled, :boolean, default: false

  def counter_controls(assigns) do
    ~H"""
    <div
      class="inline-flex items-center gap-1 rounded-lg border border-white/[0.08] bg-[#111115] p-1 shrink-0"
      aria-label="Shared counter"
    >
      <button
        type="button"
        disabled={@disabled}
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
        disabled={@disabled}
        phx-click="inc"
        aria-label="Increment counter"
        class="flex h-7 w-7 items-center justify-center rounded-md text-sm font-medium text-zinc-400 hover:bg-white/[0.08] hover:text-zinc-100 active:bg-white/[0.12] transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
      >
        +
      </button>
    </div>
    """
  end

  attr :show, :boolean, required: true

  def partition_banner(assigns) do
    ~H"""
    <div
      :if={@show}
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
    """
  end

  attr :priority, :string, required: true
  attr :priorities, :list, required: true
  attr :open, :boolean, default: false
  attr :disabled, :boolean, default: false

  def priority_picker(assigns) do
    ~H"""
    <div
      class="relative flex-1 sm:flex-none"
      phx-click-away={@open && "close_priority"}
    >
      <button
        type="button"
        disabled={@disabled}
        phx-click="toggle_priority"
        aria-haspopup="listbox"
        aria-expanded={to_string(@open)}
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
            @open && "rotate-180 text-zinc-300"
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
        :if={@open}
        role="listbox"
        aria-label="Select priority"
        phx-window-keydown="close_priority"
        phx-key="Escape"
        class="absolute left-0 sm:right-0 sm:left-auto mt-1.5 w-full sm:w-36 z-30 rounded-lg border border-white/[0.11] bg-[#141418]/95 backdrop-blur-xl p-1 shadow-[0_12px_32px_rgba(0,0,0,0.65)]"
      >
        <button
          :for={opt <- @priorities}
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
      </div>
    </div>
    """
  end

  attr :filter, :string, required: true
  attr :statuses, :list, required: true
  attr :filtered_count, :integer, required: true
  attr :total_count, :integer, required: true

  def status_filter_bar(assigns) do
    ~H"""
    <div class="flex items-center justify-between gap-3">
      <div
        class="inline-flex items-center rounded-lg border border-white/[0.07] bg-[#111115] p-0.5"
        role="tablist"
        aria-label="Filter tasks"
      >
        <button
          :for={status <- @statuses}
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
      </div>
      <span class="text-xs text-zinc-500 tabular-nums shrink-0">
        {@filtered_count} / {@total_count}
      </span>
    </div>
    """
  end

  def status_badge_class("todo"),
    do: "border-white/[0.08] bg-white/[0.04] text-zinc-300 hover:bg-white/[0.08]"

  def status_badge_class("doing"),
    do: "border-amber-400/20 bg-amber-400/10 text-amber-300 hover:bg-amber-400/15"

  def status_badge_class("done"),
    do: "border-emerald-400/20 bg-emerald-400/10 text-emerald-300 hover:bg-emerald-400/15"

  def status_badge_class(_),
    do: "border-white/[0.08] bg-white/[0.04] text-zinc-300 hover:bg-white/[0.08]"

  def status_dot_class("todo"), do: "bg-zinc-400"
  def status_dot_class("doing"), do: "bg-amber-400"
  def status_dot_class("done"), do: "bg-emerald-400"
  def status_dot_class(_), do: "bg-zinc-400"

  def priority_dot_class("high"), do: "bg-[#ff6166]"
  def priority_dot_class("normal"), do: "bg-[#52a8ff]"
  def priority_dot_class(_), do: "bg-[#71717a]"
end
