// ============================================================================
// Embedded Elixir Hot-Upgrade Templates for Stock Demo.BoardState & Demo.Tasks
// ============================================================================
// Must remain 100% wire-compatible with app/lib/demo/ (5-tuple :peer_sync_hello
// and :peer_sync_ack, :phx_cluster_primary routing, cycle_status).

export const DEMO_BOARD_STATE_UPGRADE_ELIXIR = `# Upgrade stock single-node Demo.BoardState in-memory (zero disk edits) ONLY when
# Demo.BoardState is an unmodified stock module (exact export subset, zero dropped
# functions) and Phoenix.CodeReloader is idle so we never race a live compile.
if Process.whereis(Demo.BoardState) != nil and not function_exported?(Demo.BoardState, :cluster_aware?, 0) do
  reloader_idle =
    case Process.whereis(Phoenix.CodeReloader.Server) do
      nil ->
        true
      pid ->
        try do
          _ = :sys.get_state(pid, 10_000)
          true
        catch
          _, _ -> false
        end
    end

  stock_board_exports =
    MapSet.new([
      {:start_link, 0},
      {:start_link, 1},
      {:child_spec, 1},
      {:get_state, 0},
      {:join, 1},
      {:adjust_counter, 1},
      {:init, 1},
      {:handle_call, 3},
      {:handle_cast, 2},
      {:handle_info, 2},
      {:terminate, 2},
      {:code_change, 3}
    ])

  actual_board_exports =
    try do
      Demo.BoardState.__info__(:functions) |> MapSet.new()
    rescue
      _ -> nil
    end

  stock_state =
    if reloader_idle and
         is_struct(actual_board_exports, MapSet) and
         MapSet.size(actual_board_exports) > 0 and
         MapSet.subset?(actual_board_exports, stock_board_exports) and
         not function_exported?(Demo.BoardState, :cluster_aware?, 0) do
      try do
        :sys.get_state(Demo.BoardState, 5_000)
      catch
        _, _ -> nil
      end
    else
      nil
    end

  if is_map(stock_state) and Map.has_key?(stock_state, :pids) and Map.has_key?(stock_state, :refs) do
    try do
      Code.compile_string(~S"""
    defmodule Demo.BoardState do
      use GenServer
      @topic "board"
      @cluster_topic "board:cluster"

      def cluster_aware?, do: true
      def start_link(_opts \\\\ []), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
      def get_state, do: GenServer.call(__MODULE__, :get_state)
      def join(pid) when is_pid(pid), do: GenServer.call(__MODULE__, {:join, pid})
      def adjust_counter(delta) when is_integer(delta), do: GenServer.call(__MODULE__, {:adjust_counter, delta})
      def enable_cluster_sync, do: GenServer.call(__MODULE__, :enable_cluster_sync)

      @impl true
      def init(:ok) do
        state =
          %{pos: %{}, neg: %{}, refs: %{}, pids: %{}, peer_online: %{}, cluster_synced: false, nodes_monitored: nil}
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

      def handle_call(:get_state, _from, raw) do
        s = norm(raw)
        {:reply, %{counter: counter_value(s), online: total_online(s)}, s}
      end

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

      defp counter_value(s), do: Enum.sum(Map.values(s.pos)) - Enum.sum(Map.values(s.neg))
      defp total_online(s), do: map_size(s.pids) + Enum.sum(Map.values(s.peer_online))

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

      defp broadcast_local(msg), do: Phoenix.PubSub.local_broadcast(Demo.PubSub, @topic, msg)

      defp broadcast_cluster(msg) do
        if Node.alive?(), do: Phoenix.PubSub.broadcast_from(Demo.PubSub, self(), @cluster_topic, msg)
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
    """)
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
  end
end`;

export const DEMO_TASKS_UPGRADE_ELIXIR = `# Upgrade stock single-node Demo.Tasks in-memory (zero disk edits) ONLY when
# running SQLite AND Demo.Tasks is an unmodified 6-function stock module so we
# NEVER clobber PostgreSQL apps or user/AI-added functions on Demo.Tasks.
if Code.ensure_loaded?(Demo.Repo) and
     function_exported?(Demo.Repo, :__adapter__, 0) and
     Demo.Repo.__adapter__() == Ecto.Adapters.SQLite3 and
     Code.ensure_loaded?(Demo.Tasks) and
     Code.ensure_loaded?(Demo.Tasks.Task) and
     function_exported?(Demo.Tasks, :list_tasks, 0) and
     function_exported?(Demo.Tasks, :cycle_status, 1) and
     not function_exported?(Demo.Tasks, :cluster_aware?, 0) do
  reloader_idle =
    case Process.whereis(Phoenix.CodeReloader.Server) do
      nil ->
        true
      pid ->
        try do
          _ = :sys.get_state(pid, 10_000)
          true
        catch
          _, _ -> false
        end
    end

  stock_tasks_exports =
    MapSet.new([
      {:list_tasks, 0},
      {:create_task, 1},
      {:cycle_status, 1},
      {:delete_task, 1},
      {:get_task, 1},
      {:get_task!, 1}
    ])

  actual_tasks_exports =
    try do
      Demo.Tasks.__info__(:functions) |> MapSet.new()
    rescue
      _ -> nil
    end

  if reloader_idle and
       is_struct(actual_tasks_exports, MapSet) and
       MapSet.size(actual_tasks_exports) > 0 and
       MapSet.subset?(actual_tasks_exports, stock_tasks_exports) and
       not function_exported?(Demo.Tasks, :cluster_aware?, 0) do
    try do
      Code.compile_string(~S"""
  defmodule Demo.Tasks do
    import Ecto.Query
    alias Demo.Repo
    alias Demo.Tasks.Task

    def cluster_aware?, do: true

    def list_tasks do
      with_primary_read(:list_tasks, [], [], fn ->
        Task |> order_by([t], desc: t.id) |> Repo.all()
      end)
    end

    def create_task(attrs) do
      with_primary_write(:create_task, [attrs], fn ->
        %Task{}
        |> Task.changeset(attrs)
        |> Repo.insert()
      end)
    end

    def cycle_status(%Task{} = task) do
      with_primary_write(:cycle_status, [task], fn ->
        next =
          case task.status do
            "todo" -> "doing"
            "doing" -> "done"
            _ -> "todo"
          end
        task
        |> Task.changeset(%{status: next})
        |> Repo.update()
      end)
    end

    def delete_task(%Task{} = task) do
      with_primary_write(:delete_task, [task], fn ->
        Repo.delete(task)
      end)
    end

    def get_task(id) do
      with_primary_read(:get_task, [id], nil, fn ->
        Repo.get(Task, id)
      end)
    end

    def get_task!(id) do
      case with_primary_write(:get_task!, [id], fn ->
             Repo.get!(Task, id)
           end) do
        {:error, :primary_unreachable} ->
          raise RuntimeError, "Primary database unreachable"
        task ->
          task
      end
    end

    defp primary_route do
      if function_exported?(Repo, :__adapter__, 0) and
           Repo.__adapter__() == Ecto.Adapters.SQLite3 do
        case :persistent_term.get(:phx_cluster_primary, nil) do
          nil ->
            :local
          :pending ->
            :unreachable
          primary when primary == node() ->
            :local
          primary when is_atom(primary) ->
            if Node.alive?() and primary in Node.list() do
              {:remote, primary}
            else
              :unreachable
            end
          _ ->
            :local
        end
      else
        :local
      end
    end

    defp with_primary_read(fun, args, unavailable_val, local_fn) do
      case primary_route() do
        :local ->
          local_fn.()
        :unreachable ->
          unavailable_val
        {:remote, primary} ->
          case :rpc.call(primary, __MODULE__, fun, args, 5_000) do
            {:badrpc, _reason} ->
              unavailable_val
            result ->
              result
          end
      end
    end

    defp with_primary_write(fun, args, local_fn) do
      case primary_route() do
        :local ->
          local_fn.()
        :unreachable ->
          {:error, :primary_unreachable}
        {:remote, primary} ->
          case :rpc.call(primary, __MODULE__, fun, args, 5_000) do
            {:badrpc, {:EXIT, {%Ecto.StaleEntryError{} = err, _stack}}} ->
              raise err
            {:badrpc, {:EXIT, {%Ecto.NoResultsError{} = err, _stack}}} ->
              raise err
            {:badrpc, _reason} ->
              {:error, :primary_unreachable}
            result ->
              result
          end
      end
    end
  end
  """)
    rescue
      _ -> :ok
    catch
      _, _ -> :ok
    end
  end
end`;
