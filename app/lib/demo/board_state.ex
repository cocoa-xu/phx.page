defmodule Demo.BoardState do
  @moduledoc """
  Supervised shared state for the Task Board counter and live viewer presence.

  Monitors each connected `DemoWeb.HomeLive` process locally and syncs counter
  state (via an idempotent PN-Counter CRDT) and cluster-wide viewer presence
  across distributed Erlang cluster nodes over `Demo.PubSub`.
  """

  use GenServer

  @topic "board"
  @cluster_topic "board:cluster"

  def cluster_aware?, do: true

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

  def enable_cluster_sync do
    GenServer.call(__MODULE__, :enable_cluster_sync)
  end

  @impl true
  def init(:ok) do
    state =
      %{
        pos: %{},
        neg: %{},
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

    {:reply, :ok, s2}
  end

  @impl true
  def handle_call(:get_state, _from, raw) do
    s = norm(raw)
    {:reply, %{counter: counter_value(s), online: total_online(s)}, s}
  end

  @impl true
  def handle_call({:join, pid}, _from, raw) do
    s = maybe_attach_cluster(raw)

    if Map.has_key?(s.pids, pid) do
      {:reply, %{counter: counter_value(s), online: total_online(s)}, s}
    else
      ref = Process.monitor(pid)
      s2 = %{s | refs: Map.put(s.refs, ref, pid), pids: Map.put(s.pids, pid, ref)}
      tot = total_online(s2)
      broadcast_local({:online_updated, tot})
      broadcast_cluster({:peer_presence, node(), map_size(s2.pids)})
      {:reply, %{counter: counter_value(s2), online: tot}, s2}
    end
  end

  @impl true
  def handle_call({:adjust_counter, delta}, _from, raw) do
    s = maybe_attach_cluster(raw)
    key = node()

    s2 =
      cond do
        delta > 0 -> %{s | pos: Map.update(s.pos, key, delta, &(&1 + delta))}
        delta < 0 -> %{s | neg: Map.update(s.neg, key, -delta, &(&1 - delta))}
        true -> s
      end

    val = counter_value(s2)
    broadcast_local({:counter_updated, val})
    broadcast_cluster({:peer_pn_state, key, s2.pos, s2.neg})
    {:reply, val, s2}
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

  def handle_info({:peer_pn_state, from_node, peer_pos, peer_neg}, raw)
      when is_map(peer_pos) and is_map(peer_neg) do
    s = norm(raw)

    if from_node == node() do
      {:noreply, s}
    else
      {:noreply, merge_pn(s, peer_pos, peer_neg)}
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
    broadcast_local(:tasks_updated)
    {:noreply, s}
  end

  def handle_info({:nodedown, peer_node}, raw) do
    s = norm(raw)
    prev_tot = total_online(s)
    s2 = %{s | peer_online: Map.delete(s.peer_online, peer_node)}
    if total_online(s2) != prev_tot, do: broadcast_local({:online_updated, total_online(s2)})
    broadcast_local(:tasks_updated)
    {:noreply, s2}
  end

  def handle_info({:peer_sync_hello, peer_node, peer_count, peer_pos, peer_neg}, raw)
      when is_integer(peer_count) and peer_count >= 0 and is_map(peer_pos) and is_map(peer_neg) do
    s = maybe_attach_cluster(raw)

    if peer_node == node() or peer_node not in Node.list() do
      {:noreply, s}
    else
      s2 = merge_peer_sync(s, peer_node, peer_count, peer_pos, peer_neg)
      send({__MODULE__, peer_node}, {:peer_sync_ack, node(), map_size(s2.pids), s2.pos, s2.neg})
      {:noreply, s2}
    end
  end

  def handle_info({:peer_sync_ack, peer_node, peer_count, peer_pos, peer_neg}, raw)
      when is_integer(peer_count) and peer_count >= 0 and is_map(peer_pos) and is_map(peer_neg) do
    s = norm(raw)

    if peer_node == node() or peer_node not in Node.list() do
      {:noreply, s}
    else
      {:noreply, merge_peer_sync(s, peer_node, peer_count, peer_pos, peer_neg)}
    end
  end

  def handle_info(_other, raw), do: {:noreply, norm(raw)}

  defp norm(s) do
    {pos, neg} =
      case {Map.get(s, :pos), Map.get(s, :neg)} do
        {p, n} when is_map(p) and is_map(n) ->
          {p, n}

        _ ->
          c = Map.get(s, :counter, 0)
          key = node()
          p = if is_integer(c) and c > 0, do: %{key => c}, else: %{}
          n = if is_integer(c) and c < 0, do: %{key => -c}, else: %{}
          {p, n}
      end

    {pos, neg} =
      if Node.alive?() do
        {migrate_nonode(pos, node()), migrate_nonode(neg, node())}
      else
        {pos, neg}
      end

    s
    |> Map.put(:pos, pos)
    |> Map.put(:neg, neg)
    |> Map.put_new(:peer_online, %{})
    |> Map.put_new(:cluster_synced, false)
    |> Map.put_new(:nodes_monitored, nil)
  end

  defp migrate_nonode(map, live_node) do
    case Map.pop(map, :nonode@nohost) do
      {nil, _} -> map
      {v, rest} when is_integer(v) and v > 0 -> Map.update(rest, live_node, v, &(&1 + v))
      {_, rest} -> rest
    end
  end

  defp counter_value(s) do
    Enum.sum(Map.values(s.pos)) - Enum.sum(Map.values(s.neg))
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
    Phoenix.PubSub.local_broadcast(Demo.PubSub, @topic, msg)
  end

  defp broadcast_cluster(msg) do
    if Node.alive?() do
      Phoenix.PubSub.broadcast_from(Demo.PubSub, self(), @cluster_topic, msg)
    end
  end

  defp send_sync_hello(peer_node, s) do
    send({__MODULE__, peer_node}, {:peer_sync_hello, node(), map_size(s.pids), s.pos, s.neg})
  end

  defp sanitize_pn_map(m) do
    Enum.reduce(m, %{}, fn
      {k, v}, acc when is_atom(k) and is_integer(v) and v >= 0 -> Map.put(acc, k, v)
      _, acc -> acc
    end)
  end

  defp merge_pn(s, peer_pos, peer_neg) do
    prev_val = counter_value(s)
    pos2 = Map.merge(s.pos, sanitize_pn_map(peer_pos), fn _k, a, b -> max(a, b) end)
    neg2 = Map.merge(s.neg, sanitize_pn_map(peer_neg), fn _k, a, b -> max(a, b) end)
    s2 = %{s | pos: pos2, neg: neg2}
    next_val = counter_value(s2)
    if next_val != prev_val, do: broadcast_local({:counter_updated, next_val})
    s2
  end

  defp merge_peer_sync(s, peer_node, peer_count, peer_pos, peer_neg) do
    prev_tot = total_online(s)
    s2 = merge_pn(s, peer_pos, peer_neg)
    s3 = %{s2 | peer_online: Map.put(s2.peer_online, peer_node, peer_count)}
    if total_online(s3) != prev_tot, do: broadcast_local({:online_updated, total_online(s3)})
    s3
  end
end
