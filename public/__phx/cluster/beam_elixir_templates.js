// ============================================================================
// Embedded Elixir Guest BEAM Mesh Bootstrap Builder (VirtualEpmd & ClusterMesh)
// ============================================================================
// Builds the in-memory Elixir bootstrap script executed via Tidewave
// project_eval to start VirtualEpmd on 127.0.0.1:4369, upgrade stock
// Demo.BoardState/Demo.Tasks, and configure PhxPage.ClusterMesh.

import { ERLANG_DIST_PORT, VALID_MESH_ROLES, erlNodeShortName } from "./mesh_codec.js";
import { DEMO_BOARD_STATE_UPGRADE_ELIXIR, DEMO_TASKS_UPGRADE_ELIXIR } from "./beam_demo_upgrades.js";

const VIRTUAL_EPMD_ELIXIR = `unless Code.ensure_loaded?(PhxPage.VirtualEpmd) do
  Code.compile_string(~S"""
  defmodule PhxPage.VirtualEpmd do
    use GenServer
    @max_conns 64

    def start(opts \\\\ []) do
      GenServer.start(__MODULE__, opts, name: __MODULE__)
    end

    def ensure_started do
      case Process.whereis(__MODULE__) do
        pid when is_pid(pid) -> {:ok, pid}
        nil -> start(port: 4369)
      end
    end

    def register_peer(name, port) when is_binary(name) and is_integer(port) do
      GenServer.call(__MODULE__, {:register_peer, name, port})
    end

    def unregister_peer(name) when is_binary(name) do
      GenServer.call(__MODULE__, {:unregister_peer, name})
    end

    @impl true
    def init(opts) do
      port = Keyword.get(opts, :port, 4369)
      case :gen_tcp.listen(port, [:binary, {:ip, {127, 0, 0, 1}}, {:active, false}, {:reuseaddr, true}]) do
        {:ok, lsock} ->
          srv = self()
          spawn_link(fn -> accept_loop(lsock, srv) end)
          {:ok, %{port: port, lsock: lsock, nodes: %{}, creation: 1, conns: %{}}}
        {:error, reason} ->
          {:stop, {:epmd_listen_failed, reason}}
      end
    end

    @impl true
    def handle_call({:track_conn, pid}, _from, state) do
      if map_size(state.conns) >= @max_conns do
        {:reply, :busy, state}
      else
        ref = Process.monitor(pid)
        {:reply, :ok, %{state | conns: Map.put(state.conns, ref, pid)}}
      end
    end

    def handle_call({:register_peer, name, port}, _from, state) do
      {:reply, :ok, %{state | nodes: Map.put(state.nodes, name, port)}}
    end

    def handle_call({:unregister_peer, name}, _from, state) do
      {:reply, :ok, %{state | nodes: Map.delete(state.nodes, name)}}
    end

    def handle_call({:alive2, name, port}, _from, state) do
      c = state.creation
      {:reply, c, %{state | creation: c + 1, nodes: Map.put(state.nodes, name, port)}}
    end

    def handle_call({:lookup, name}, _from, state) do
      {:reply, Map.get(state.nodes, name), state}
    end

    def handle_call(:names, _from, state) do
      {:reply, {state.port, state.nodes}, state}
    end

    @impl true
    def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
      {:noreply, %{state | conns: Map.delete(state.conns, ref)}}
    end

    def handle_info(_other, state), do: {:noreply, state}

    defp accept_loop(lsock, srv) do
      case :gen_tcp.accept(lsock) do
        {:ok, sock} ->
          pid = spawn(fn ->
            receive do
              {:epmd_sock, ^sock} ->
                try do
                  handle_conn(sock, srv)
                after
                  :gen_tcp.close(sock)
                end
            after
              2000 ->
                :gen_tcp.close(sock)
            end
          end)
          case GenServer.call(srv, {:track_conn, pid}) do
            :ok ->
              case :gen_tcp.controlling_process(sock, pid) do
                :ok -> send(pid, {:epmd_sock, sock})
                _ ->
                  :gen_tcp.close(sock)
                  Process.exit(pid, :kill)
              end
            :busy ->
              :gen_tcp.close(sock)
              Process.exit(pid, :kill)
          end
          accept_loop(lsock, srv)
        _ ->
          :ok
      end
    end

    defp handle_conn(sock, srv) do
      with {:ok, <<len::16>>} <- :gen_tcp.recv(sock, 2, 5000),
           true <- len > 0 and len <= 1024,
           {:ok, payload} <- :gen_tcp.recv(sock, len, 5000) do
        case payload do
          <<120, port::16, _nt::8, _pr::8, _hi::16, _lo::16, nlen::16, name::binary-size(nlen), _rest::binary>> ->
            creation = GenServer.call(srv, {:alive2, name, port})
            :gen_tcp.send(sock, <<118, 0, creation::32>>)
            wait_close(sock)
          <<122, name::binary>> ->
            case GenServer.call(srv, {:lookup, name}) do
              nil ->
                :gen_tcp.send(sock, <<119, 1>>)
              p ->
                :gen_tcp.send(sock, <<119, 0, p::16, 77, 0, 6::16, 5::16, byte_size(name)::16, name::binary, 0::16>>)
            end
          <<110>> ->
            {ep, nodes} = GenServer.call(srv, :names)
            body = Enum.map_join(nodes, "", fn {n, p} -> "name \#{n} at port \#{p}\\n" end)
            :gen_tcp.send(sock, <<ep::32, body::binary>>)
          _ ->
            :ok
        end
      else
        _ -> :ok
      end
    end

    defp wait_close(sock) do
      case :gen_tcp.recv(sock, 0, 60_000) do
        {:error, :timeout} -> wait_close(sock)
        _ -> :ok
      end
    end
  end
  """)
end`;

const CLUSTER_MESH_MODULE_ELIXIR = `unless Code.ensure_loaded?(PhxPage.ClusterMesh) do
  Code.compile_string(~S"""
  defmodule PhxPage.ClusterMesh do
    def ensure_distributed(short_name, role \\\\ "web")
        when is_binary(short_name) and is_binary(role) do
      {:ok, _} = PhxPage.VirtualEpmd.ensure_started()
      target = String.to_atom("\#{short_name}@127.0.0.1")
      if Node.alive?() do
        if node() != target do
          :net_kernel.stop()
          start_net(target)
        end
      else
        start_net(target)
      end
      if role == "control" do
        :persistent_term.put(:phx_cluster_primary, node())
      else
        case :persistent_term.get(:phx_cluster_primary, nil) do
          nil ->
            :persistent_term.put(:phx_cluster_primary, :pending)
          p when p == node() ->
            :persistent_term.put(:phx_cluster_primary, :pending)
          _existing ->
            :ok
        end
      end
      if Process.whereis(Demo.BoardState) != nil and function_exported?(Demo.BoardState, :enable_cluster_sync, 0) do
        try do Demo.BoardState.enable_cluster_sync() rescue _ -> :ok end
      end
      unless Node.alive?(), do: raise "node not alive after net_kernel start"
      "MESH_BOOT_OK:" <> to_string(node())
    end

    defp start_net(target) do
      Application.put_env(:kernel, :inet_dist_use_interface, {127, 0, 0, 1})
      Application.put_env(:kernel, :inet_dist_listen_min, ${ERLANG_DIST_PORT})
      Application.put_env(:kernel, :inet_dist_listen_max, ${ERLANG_DIST_PORT})
      case :net_kernel.start(target, %{name_domain: :longnames}) do
        {:ok, _} -> :ok
        {:error, {:already_started, _}} -> :ok
        other -> raise "net_kernel start failed: \#{inspect(other)}"
      end
      rand_cookie = :crypto.strong_rand_bytes(24) |> Base.encode16(case: :lower)
      :erlang.set_cookie(node(), String.to_atom("local_\#{rand_cookie}"))
      :ok
    end

    def prepare_peer(peer_short, local_port, cookie_str, peer_role \\\\ "web")
        when is_binary(peer_short) and is_integer(local_port) and is_binary(cookie_str) and is_binary(peer_role) do
      {:ok, _} = PhxPage.VirtualEpmd.ensure_started()
      :ok = PhxPage.VirtualEpmd.register_peer(peer_short, local_port)
      peer_atom = String.to_atom("\#{peer_short}@127.0.0.1")
      :erlang.set_cookie(peer_atom, String.to_atom(cookie_str))
      if peer_role == "control" and :persistent_term.get(:phx_cluster_primary, nil) != node() do
        :persistent_term.put(:phx_cluster_primary, peer_atom)
      end
      "MESH_PREPARED:" <> peer_short
    end

    def connect_peer(peer_short) when is_binary(peer_short) do
      peer_atom = String.to_atom("\#{peer_short}@127.0.0.1")
      res =
        case Node.connect(peer_atom) do
          true -> true
          _ ->
            Process.sleep(250)
            Node.connect(peer_atom)
        end
      if res == true do
        if Process.whereis(Demo.BoardState) != nil and function_exported?(Demo.BoardState, :enable_cluster_sync, 0) do
          try do Demo.BoardState.enable_cluster_sync() rescue _ -> :ok end
        end
        if Process.whereis(Demo.PubSub) != nil do
          try do Phoenix.PubSub.local_broadcast(Demo.PubSub, "board", :tasks_updated) rescue _ -> :ok end
        end
      end
      if res == true, do: "MESH_LINKED:" <> peer_short, else: "MESH_PENDING:" <> peer_short
    end

    def disconnect_peer(peer_short) when is_binary(peer_short) do
      if Process.whereis(PhxPage.VirtualEpmd) != nil do
        PhxPage.VirtualEpmd.unregister_peer(peer_short)
      end
      peer_atom = String.to_atom("\#{peer_short}@127.0.0.1")
      # Keep :phx_cluster_primary intact during transient partitions so SQLite
      # nodes enforce read-only mode instead of reverting to local writes
      if Node.alive?() do
        Node.disconnect(peer_atom)
        rand_cookie = :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
        :erlang.set_cookie(peer_atom, String.to_atom("revoked_\#{rand_cookie}"))
      end
      if Process.whereis(Demo.PubSub) != nil do
        try do Phoenix.PubSub.local_broadcast(Demo.PubSub, "board", :tasks_updated) rescue _ -> :ok end
      end
      "MESH_DISCONNECTED:" <> peer_short
    end

    def leave_cluster(expected_short \\\\ nil) do
      matches_node? =
        expected_short in [nil, ""] or
          not Node.alive?() or
          (is_binary(expected_short) and node() == String.to_atom("\#{expected_short}@127.0.0.1"))

      if matches_node? do
        :persistent_term.erase(:phx_cluster_primary)
        if Process.whereis(Demo.PubSub) != nil do
          msg =
            if function_exported?(Demo.Tasks, :fetch_board_snapshot, 1),
              do: :board_reconciled,
              else: :tasks_updated
          try do Phoenix.PubSub.local_broadcast(Demo.PubSub, "board", msg) rescue _ -> :ok end
        end
        "MESH_LEFT"
      else
        "MESH_LEFT_SKIPPED"
      end
    end

    def status do
      peers_csv = Enum.map_join(Node.list(), ",", &to_string/1)
      "MESH_STATUS:" <> to_string(Node.alive?()) <> ":" <> to_string(node()) <> ":" <> peers_csv
    end
  end
  """)
end`;

export function buildGuestMeshBootstrapElixir(myNodeId, myRole = "web") {
  const shortName = erlNodeShortName(myNodeId);
  const safeRole = VALID_MESH_ROLES.has(myRole) ? myRole : "web";
  return `
Code.compiler_options(ignore_module_conflict: true)

${VIRTUAL_EPMD_ELIXIR}

${DEMO_BOARD_STATE_UPGRADE_ELIXIR}

${DEMO_TASKS_UPGRADE_ELIXIR}

${CLUSTER_MESH_MODULE_ELIXIR}

apply(PhxPage.ClusterMesh, :ensure_distributed, ["${shortName}", "${safeRole}"])
`;
}
