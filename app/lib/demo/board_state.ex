defmodule Demo.BoardState do
  @moduledoc """
  Supervised shared state for the Task Board counter and live viewer presence.

  Monitors each connected `DemoWeb.HomeLive` process so disconnects and closed
  tabs automatically decrement the online count and broadcast updates over
  `Demo.PubSub`.
  """

  use GenServer

  @topic "board"

  def start_link(_opts \\ []) do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @spec get_state() :: %{counter: integer(), online: non_neg_integer()}
  def get_state do
    GenServer.call(__MODULE__, :get_state)
  end

  @spec join(pid()) :: %{counter: integer(), online: non_neg_integer()}
  def join(pid) when is_pid(pid) do
    GenServer.call(__MODULE__, {:join, pid})
  end

  @spec adjust_counter(integer()) :: integer()
  def adjust_counter(delta) when is_integer(delta) do
    GenServer.call(__MODULE__, {:adjust_counter, delta})
  end

  @impl true
  def init(:ok) do
    {:ok, %{counter: 0, refs: %{}, pids: %{}}}
  end

  @impl true
  def handle_call(:get_state, _from, state) do
    {:reply, %{counter: state.counter, online: map_size(state.pids)}, state}
  end

  @impl true
  def handle_call({:join, pid}, _from, state) do
    if Map.has_key?(state.pids, pid) do
      {:reply, %{counter: state.counter, online: map_size(state.pids)}, state}
    else
      ref = Process.monitor(pid)
      refs = Map.put(state.refs, ref, pid)
      pids = Map.put(state.pids, pid, ref)
      online = map_size(pids)
      Phoenix.PubSub.broadcast(Demo.PubSub, @topic, {:online_updated, online})
      {:reply, %{counter: state.counter, online: online}, %{state | refs: refs, pids: pids}}
    end
  end

  @impl true
  def handle_call({:adjust_counter, delta}, _from, state) do
    new_counter = state.counter + delta
    Phoenix.PubSub.broadcast(Demo.PubSub, @topic, {:counter_updated, new_counter})
    {:reply, new_counter, %{state | counter: new_counter}}
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.refs, ref) do
      {nil, _refs} ->
        {:noreply, state}

      {pid, refs} ->
        pids = Map.delete(state.pids, pid)
        online = map_size(pids)
        Phoenix.PubSub.broadcast(Demo.PubSub, @topic, {:online_updated, online})
        {:noreply, %{state | refs: refs, pids: pids}}
    end
  end
end
