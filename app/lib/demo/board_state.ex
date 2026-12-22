defmodule Demo.BoardState do
  @moduledoc """
  Supervised live viewer presence and cluster reconciliation for the Task Board.

  Uses a lightweight GenServer instead of `Phoenix.Presence` because browser
  multi-tab clusters start Erlang distribution dynamically at runtime rather
  than booting in a static distributed cluster.

  Monitors each connected `DemoWeb.HomeLive` process locally, syncs cluster-wide
  viewer presence across distributed Erlang nodes over `Demo.PubSub`, and routes
  shared counter mutations through `Demo.Tasks` so the database stays the single
  source of truth.
  """

  use GenServer

  alias Demo.Tasks

  @topic "board"
  @cluster_topic "board:cluster"

  def cluster_aware?, do: true

  def topic, do: @topic

  @spec subscribe() :: :ok | {:error, term()}
  def subscribe do
    Phoenix.PubSub.subscribe(Demo.PubSub, @topic)
  end

  @spec broadcast_from(pid(), term()) :: :ok | {:error, term()}
  def broadcast_from(from_pid, msg) when is_pid(from_pid) do
    if Process.whereis(Demo.PubSub) != nil do
      Phoenix.PubSub.broadcast_from(Demo.PubSub, from_pid, @topic, msg)
    else
      :ok
    end
  end

  def start_link(_opts \\ []) do
    GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
  end

  @spec fetch_state() ::
          {:ok, %{counter: integer(), online: non_neg_integer()}}
          | {:error, :primary_unreachable}
  def fetch_state do
    online = online_count()

    case Tasks.get_counter() do
      val when is_integer(val) -> {:ok, %{counter: val, online: online}}
      {:error, :primary_unreachable} = err -> err
    end
  end

  @spec get_state() ::
          %{counter: integer() | nil, online: non_neg_integer(), db_partitioned: boolean()}
  def get_state do
    build_state(online_count())
  end

  @spec join(pid()) ::
          %{counter: integer() | nil, online: non_neg_integer(), db_partitioned: boolean()}
  def join(pid) when is_pid(pid) do
    build_state(join_presence(pid))
  end

  @spec online_count() :: non_neg_integer()
  def online_count do
    GenServer.call(__MODULE__, :online_count)
  end

  @spec join_presence(pid()) :: non_neg_integer()
  def join_presence(pid) when is_pid(pid) do
    GenServer.call(__MODULE__, {:join, pid})
  end

  @spec adjust_counter(integer()) ::
          {:ok, integer()} | {:error, :primary_unreachable | :table_missing}
  def adjust_counter(delta) when is_integer(delta) do
    case Tasks.adjust_counter(delta) do
      {:ok, new_val} ->
        broadcast_from(self(), {:counter_updated, new_val})
        {:ok, new_val}

      {:error, _reason} = err ->
        err
    end
  end

  def enable_cluster_sync do
    GenServer.call(__MODULE__, :enable_cluster_sync)
  end

  @impl true
  def init(:ok) do
    state =
      %{
        refs: %{},
        pids: %{},
        peer_online: %{},
        cluster_synced: false,
        nodes_monitored: nil
      }
      |> maybe_attach_cluster()

    if Node.alive?() do
      for peer <- Node.list(), do: send_sync_hello(peer, state)
    end

    {:ok, state}
  end

  @impl true
  def handle_call(:enable_cluster_sync, _from, raw) do
    s = maybe_attach_cluster(raw)
    prev_tot = total_online(s)
    pruned = if Node.alive?(), do: Map.take(s.peer_online, Node.list()), else: %{}
    s2 = %{s | peer_online: pruned}
    if total_online(s2) != prev_tot, do: broadcast_local({:online_updated, total_online(s2)})

    if Node.alive?() do
      for peer <- Node.list(), do: send_sync_hello(peer, s2)
    end

    broadcast_local(:board_reconciled)
    {:reply, :ok, s2}
  end

  @impl true
  def handle_call(:online_count, _from, raw) do
    s = norm(raw)
    {:reply, total_online(s), s}
  end

  @impl true
  def handle_call({:join, pid}, _from, raw) do
    s = maybe_attach_cluster(raw)

    if Map.has_key?(s.pids, pid) do
      {:reply, total_online(s), s}
    else
      ref = Process.monitor(pid)
      s2 = %{s | refs: Map.put(s.refs, ref, pid), pids: Map.put(s.pids, pid, ref)}
      tot = total_online(s2)
      broadcast_local({:online_updated, tot})
      broadcast_cluster({:peer_presence, node(), map_size(s2.pids)})
      {:reply, tot, s2}
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, _pid, _reason}, raw) do
    s = maybe_attach_cluster(raw)

    case Map.pop(s.refs, ref) do
      {nil, _} ->
        {:noreply, s}

      {pid, refs} ->
        s2 = %{s | refs: refs, pids: Map.delete(s.pids, pid)}
        tot = total_online(s2)
        broadcast_local({:online_updated, tot})
        broadcast_cluster({:peer_presence, node(), map_size(s2.pids)})
        {:noreply, s2}
    end
  end

  def handle_info({:peer_presence, from_node, count}, raw)
      when is_integer(count) and count >= 0 do
    s = norm(raw)

    if from_node == node() or from_node not in Node.list() do
      {:noreply, s}
    else
      prev_tot = total_online(s)
      s2 = %{s | peer_online: Map.put(s.peer_online, from_node, count)}
      if total_online(s2) != prev_tot, do: broadcast_local({:online_updated, total_online(s2)})
      {:noreply, s2}
    end
  end

  def handle_info({:nodeup, peer_node}, raw) do
    s = maybe_attach_cluster(raw)
    send_sync_hello(peer_node, s)
    broadcast_local(:board_reconciled)
    {:noreply, s}
  end

  def handle_info({:nodedown, peer_node}, raw) do
    s = norm(raw)
    prev_tot = total_online(s)
    s2 = %{s | peer_online: Map.delete(s.peer_online, peer_node)}
    if total_online(s2) != prev_tot, do: broadcast_local({:online_updated, total_online(s2)})
    broadcast_local(:board_reconciled)
    {:noreply, s2}
  end

  def handle_info({:peer_sync_hello, peer_node, peer_count}, raw)
      when is_integer(peer_count) and peer_count >= 0 do
    handle_peer_sync_hello(peer_node, peer_count, raw)
  end

  def handle_info({:peer_sync_hello, peer_node, peer_count, peer_pos, peer_neg}, raw)
      when is_integer(peer_count) and peer_count >= 0 and is_map(peer_pos) and is_map(peer_neg) do
    handle_peer_sync_hello(peer_node, peer_count, raw)
  end

  def handle_info({:peer_sync_ack, peer_node, peer_count}, raw)
      when is_integer(peer_count) and peer_count >= 0 do
    handle_peer_sync_ack(peer_node, peer_count, raw)
  end

  def handle_info({:peer_sync_ack, peer_node, peer_count, peer_pos, peer_neg}, raw)
      when is_integer(peer_count) and peer_count >= 0 and is_map(peer_pos) and is_map(peer_neg) do
    handle_peer_sync_ack(peer_node, peer_count, raw)
  end

  def handle_info(_other, raw), do: {:noreply, norm(raw)}

  defp handle_peer_sync_hello(peer_node, peer_count, raw) do
    s = maybe_attach_cluster(raw)

    if peer_node == node() or peer_node not in Node.list() do
      {:noreply, s}
    else
      s2 = merge_peer_presence(s, peer_node, peer_count)
      send({__MODULE__, peer_node}, {:peer_sync_ack, node(), map_size(s2.pids), %{}, %{}})
      {:noreply, s2}
    end
  end

  defp handle_peer_sync_ack(peer_node, peer_count, raw) do
    s = norm(raw)

    if peer_node == node() or peer_node not in Node.list() do
      {:noreply, s}
    else
      {:noreply, merge_peer_presence(s, peer_node, peer_count)}
    end
  end

  defp build_state(online) do
    case Tasks.get_counter() do
      val when is_integer(val) ->
        %{counter: val, online: online, db_partitioned: false}

      {:error, :primary_unreachable} ->
        %{counter: nil, online: online, db_partitioned: true}
    end
  end

  defp norm(s) do
    s
    |> Map.put_new(:refs, %{})
    |> Map.put_new(:pids, %{})
    |> Map.put_new(:peer_online, %{})
    |> Map.put_new(:cluster_synced, false)
    |> Map.put_new(:nodes_monitored, nil)
  end

  defp total_online(s) do
    map_size(s.pids) + Enum.sum(Map.values(s.peer_online))
  end

  defp maybe_attach_cluster(raw) do
    s = norm(raw)

    s =
      if not s.cluster_synced and Process.whereis(Demo.PubSub) != nil do
        Phoenix.PubSub.subscribe(Demo.PubSub, @cluster_topic)
        %{s | cluster_synced: true}
      else
        s
      end

    nk = if Node.alive?(), do: Process.whereis(:net_kernel), else: nil

    cond do
      is_pid(nk) and s.nodes_monitored != nk ->
        :net_kernel.monitor_nodes(true)
        %{s | nodes_monitored: nk}

      is_nil(nk) and s.nodes_monitored != nil ->
        %{s | nodes_monitored: nil}

      true ->
        s
    end
  end

  defp broadcast_local(msg) do
    if Process.whereis(Demo.PubSub) != nil do
      Phoenix.PubSub.local_broadcast(Demo.PubSub, @topic, msg)
    end
  end

  defp broadcast_cluster(msg) do
    if Node.alive?() and Process.whereis(Demo.PubSub) != nil do
      Phoenix.PubSub.broadcast_from(Demo.PubSub, self(), @cluster_topic, msg)
    end
  end

  defp send_sync_hello(peer_node, s) do
    send({__MODULE__, peer_node}, {:peer_sync_hello, node(), map_size(s.pids), %{}, %{}})
  end

  defp merge_peer_presence(s, peer_node, peer_count) do
    prev_tot = total_online(s)
    s2 = %{s | peer_online: Map.put(s.peer_online, peer_node, peer_count)}
    if total_online(s2) != prev_tot, do: broadcast_local({:online_updated, total_online(s2)})
    s2
  end
end
