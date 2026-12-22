// ============================================================================
// phx.page Phase 2: Post-Quantum Node-to-Node Mesh & Distributed BEAM Bridge
// ============================================================================
// Establishes a full-mesh of WebRTC DataChannels between ML-DSA-87 authenticated
// browser tabs in the same cluster, secures every link with a mandatory
// ML-KEM-1024 + P-384 + ML-DSA-87 + ChaCha20-Poly1305 peer handshake, and
// tunnels native Erlang Distribution (TCP 9100) via guest AF_VSOCK relays and
// an in-BEAM VirtualEpmd on 127.0.0.1:4369.
//
// Security invariants:
//   - Cluster root/node private keys NEVER enter the guest Linux VM.
//   - Mandatory 512-bit expectedRootPubHash pinning on BOTH initiator and responder.
//   - Each peer pair derives a unique ephemeral 256-bit Erlang cookie from its
//     PQC handshake transcript via HKDF-SHA-512 (derivePairErlangCookie).
//   - Strict least-privilege port allowlist: ONLY Erlang distribution (9100)
//     for BEAM roles, and PostgreSQL (5432) ONLY for role === "db" when allowed
//     by peer certificate. Dev ports (4000, 4007, 4098, 4099) are hard-blocked.
//   - Revocation lists are ML-DSA-87 + rootPubHash verified before application;
//     revoked, departed, or expired peers immediately lose WebRTC channels, TCP
//     streams, guest vsock relays, VirtualEpmd entries, and BEAM connections.

import {
  CLUSTER_ID_RE,
  NODE_ID_RE,
  SHA512_HEX_RE,
  PqcHandshakeInitiator,
  PqcHandshakeResponder,
  base64UrlToBytes,
  derivePairErlangCookie,
  verifyRevocationList,
} from "./cluster_crypto.js";
import {
  ChunkReassembler,
  decodeFrame,
  encodeChunkedFrames,
  sendFramesWithBackpressure,
} from "./p2p_protocol.js";
import {
  CODE_SYNC_ROLES,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  TAG_CODE_PORT,
} from "./cluster_code_sync.js";

export {
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  TAG_CODE_PORT,
};

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export const ERLANG_DIST_PORT = 9100;
export const POSTGRES_MESH_PORT = 5432;
export const PG_TUNNEL_LOCAL_PORT = 15432;
export const MESH_RELAY_PORT_MIN = 19101;
export const MESH_RELAY_PORT_MAX = 19132;
export const PG_DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
export const RESERVED_PG_DB_NAMES = Object.freeze(new Set(["postgres", "template0", "template1"]));
export function isValidClusterPgDbName(name) {
  return typeof name === "string" && PG_DB_NAME_RE.test(name) && !RESERVED_PG_DB_NAMES.has(name);
}
export const CLUSTER_ENV_KEY_RE = /^[A-Z][A-Z0-9_]{0,63}$/;
export const MAX_SLOT_ENV_VARS = 16;
export const MAX_SLOT_ENV_VAL_LEN = 512;
export const MAX_MESH_PEERS = 32;
export const MAX_UNKNOWN_PENDING_PEERS = 8;
export const MAX_STREAMS_PER_PEER = 32;
export const MAX_STREAM_WRITE_QUEUE_BYTES = 2 * 1024 * 1024;
export const STREAM_OPEN_TIMEOUT_MS = 10_000;
export const MAX_MESH_CHUNK_BYTES = 16 * 1024;
export const MAX_MESH_HANDSHAKE_FRAME_BYTES = 64 * 1024;
export const MAX_MESH_AEAD_FRAME_BYTES = 128 * 1024;
export const MESH_HANDSHAKE_TIMEOUT_MS = 12_000;
export const MESH_CONNECT_TIMEOUT_MS = 15_000;
export const TIDEWAVE_RPC_TIMEOUT_MS = 15_000;
export const MESH_RECONNECT_DELAYS_MS = Object.freeze([1500, 3000, 6000, 12000]);

const DC_FRAME_JSON = 0x31;
const DC_FRAME_AEAD = 0x32;

export const MESH_MSG_OPEN = 0x01;
export const MESH_MSG_OPEN_OK = 0x02;
export const MESH_MSG_DATA = 0x03;
export const MESH_MSG_CLOSE = 0x04;
export const MESH_MSG_OPEN_ERR = 0x05;
export const MESH_MSG_BEAM_READY = 0x06;
export const MESH_MSG_PG_ANNOUNCE = 0x07;
export const MESH_MSG_SLOT_ENV = 0x08;
export const MESH_MSG_NODE_ENV_STATE = 0x09;

const MESH_HEADER_BYTES = 7;
const TAG_CODE_LANE_HIGH_WATER = 256 * 1024;
const TAG_CODE_LANE_LOW_WATER = 64 * 1024;
const MAX_TAG_CODE_LANE_QUEUE = 128;
const TAG_CODE_BULK_TYPES = new Set([
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
]);
const PAIR_COOKIE_RE = /^c_[0-9a-f]{64}$/;
const BEAM_ROLES = new Set(["control", "web", "worker"]);
const VALID_MESH_ROLES = new Set(["control", "web", "worker", "db"]);
const VALID_ENV_SLOTS = Object.freeze(["blue", "green", "canary"]);
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const MAX_SLOT_ENV_EPOCH = 1_000_000_000;
const MAX_SLOT_ENV_EPOCH_TAG_LEN = 128;

function sanitizeSlotEnvEpochTag(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_SLOT_ENV_EPOCH_TAG_LEN) return "";
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) return "";
  return trimmed;
}

export const RESERVED_RUNTIME_ENV_PREFIXES = Object.freeze([
  "LD_",
  "ERL_",
  "ELIXIR_",
  "MIX_",
  "HEX_",
  "REBAR_",
  "POSTGRES_",
  "OPENSSL_",
  "BASH_",
  "SSL_",
  "PHX_",
  "RELEASE_",
  "PG",
]);

export const RESERVED_RUNTIME_ENV_EXACT = Object.freeze(
  new Set([
    "PATH",
    "HOME",
    "SHELL",
    "USER",
    "IFS",
    "ENV",
    "PROMPT_COMMAND",
    "DATABASE_URL",
    "CLUSTER_SLOT",
    "NODE_OPTIONS",
    "BINDIR",
    "ROOTDIR",
    "EMU",
    "PROGNAME",
    "GCONV_PATH",
    "HOSTALIASES",
    "TMPDIR",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "ZDOTDIR",
    "FPATH",
    "MAIL",
    "MAILPATH",
    "TERM",
    "GLIBC_TUNABLES",
    "SSLKEYLOGFILE",
    "HEART_COMMAND",
  ])
);

export const RESERVED_CLUSTER_ENV_KEYS = Object.freeze(
  new Set([
    ...RESERVED_RUNTIME_ENV_EXACT,
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "ERL_FLAGS",
    "ERL_AFLAGS",
    "ERL_ZFLAGS",
    "ERL_LIBS",
    "ELIXIR_ERL_OPTIONS",
    "ELIXIR_EDITOR",
    "MIX_ENV",
    "MIX_HOME",
    "HEX_HOME",
    "HEX_MIRROR",
    "BASH_ENV",
    "PHX_DB_PATH",
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PHX_PG_DATABASE",
    "POSTGRES_HOST",
    "POSTGRES_PORT",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "SSL_CERT_FILE",
    "PHX_SECRET_KEY_BASE",
  ])
);

export function isReservedRuntimeEnvKey(key) {
  if (typeof key !== "string") return true;
  const upper = key.trim().toUpperCase();
  if (!upper) return true;
  if (RESERVED_RUNTIME_ENV_EXACT.has(upper)) return true;
  for (const prefix of RESERVED_RUNTIME_ENV_PREFIXES) {
    if (upper.startsWith(prefix)) return true;
  }
  return false;
}

export function sanitizeClusterSlotEnv(rawEnv) {
  const out = {};
  if (!rawEnv || typeof rawEnv !== "object" || Array.isArray(rawEnv)) return out;
  let count = 0;
  for (const [k, v] of Object.entries(rawEnv)) {
    if (count >= MAX_SLOT_ENV_VARS) break;
    if (typeof k !== "string" || !CLUSTER_ENV_KEY_RE.test(k)) continue;
    if (isReservedRuntimeEnvKey(k)) continue;
    if (typeof v !== "string") continue;
    if (v.length > MAX_SLOT_ENV_VAL_LEN || /[\u0000-\u001f\u007f]/.test(v)) continue;
    out[k] = v;
    count += 1;
  }
  return out;
}

export function sanitizeSlotEnvConfig(rawConfig) {
  const epoch =
    Number.isSafeInteger(rawConfig?.epoch) && rawConfig.epoch >= 0 ? rawConfig.epoch : 0;
  const slots = {
    blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
    green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
    canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
  };
  const srcSlots = rawConfig?.slots;
  if (srcSlots && typeof srcSlots === "object") {
    for (const slot of VALID_ENV_SLOTS) {
      const entry = srcSlots[slot];
      if (!entry || typeof entry !== "object") continue;
      const rawProv = typeof entry.pgProviderNodeId === "string" ? entry.pgProviderNodeId.trim() : "";
      const stagedEpoch =
        Number.isSafeInteger(entry.stagedEpoch) && entry.stagedEpoch >= 0
          ? entry.stagedEpoch
          : 0;
      const applyEpoch =
        Number.isSafeInteger(entry.applyEpoch) && entry.applyEpoch >= 0
          ? entry.applyEpoch
          : 0;
      slots[slot] = {
        pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
        env: sanitizeClusterSlotEnv(entry.env),
        stagedEpoch,
        applyEpoch,
      };
    }
  }
  return { epoch, slots };
}

export function encodeMeshFrame(msgType, streamId, port = 0, payload = null) {
  const body =
    payload instanceof Uint8Array
      ? payload
      : payload instanceof ArrayBuffer
        ? new Uint8Array(payload)
        : ArrayBuffer.isView(payload)
          ? new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength)
          : new Uint8Array(0);
  const out = new Uint8Array(MESH_HEADER_BYTES + body.byteLength);
  const view = new DataView(out.buffer);
  out[0] = msgType & 0xff;
  view.setUint32(1, streamId >>> 0, false);
  view.setUint16(5, port & 0xffff, false);
  if (body.byteLength > 0) {
    out.set(body, MESH_HEADER_BYTES);
  }
  return out;
}

export function decodeMeshFrame(rawBytes) {
  const bytes =
    rawBytes instanceof Uint8Array
      ? rawBytes
      : rawBytes instanceof ArrayBuffer
        ? new Uint8Array(rawBytes)
        : ArrayBuffer.isView(rawBytes)
          ? new Uint8Array(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength)
          : null;
  if (!bytes || bytes.byteLength < MESH_HEADER_BYTES) {
    throw new Error("Truncated mesh frame");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const msgType = bytes[0];
  const streamId = view.getUint32(1, false);
  const port = view.getUint16(5, false);
  const payload = bytes.subarray(MESH_HEADER_BYTES);
  return { msgType, streamId, port, payload };
}

export function isMeshPortAllowedForPeer(
  localRole,
  peerCertPayload,
  targetPort,
  opts = undefined
) {
  if (!Number.isInteger(targetPort) || targetPort < 1 || targetPort > 65535) {
    return false;
  }
  const peerRole = peerCertPayload?.role;
  if (targetPort === ERLANG_DIST_PORT) {
    return BEAM_ROLES.has(localRole) && BEAM_ROLES.has(peerRole);
  }
  if (targetPort === POSTGRES_MESH_PORT) {
    const pgShared =
      opts && opts.localPgShared !== undefined ? Boolean(opts.localPgShared) : localRole === "db";
    const providerAllowed = (localRole === "db" || localRole === "control") && pgShared;
    const allowed = Array.isArray(peerCertPayload?.allowedPorts)
      ? peerCertPayload.allowedPorts
      : [];
    return providerAllowed && BEAM_ROLES.has(peerRole) && allowed.includes(POSTGRES_MESH_PORT);
  }
  return false;
}

function isValidRelayPort(port) {
  return (
    Number.isInteger(port) &&
    ((port >= MESH_RELAY_PORT_MIN && port <= MESH_RELAY_PORT_MAX) || port === PG_TUNNEL_LOCAL_PORT)
  );
}

export function erlNodeShortName(nodeId) {
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
    throw new Error("Invalid cluster nodeId");
  }
  return `n_${nodeId}`;
}

export function erlNodeFullName(nodeId) {
  return `${erlNodeShortName(nodeId)}@127.0.0.1`;
}

export function buildGuestMeshBootstrapElixir(myNodeId, myRole = "web") {
  const shortName = erlNodeShortName(myNodeId);
  const safeRole = VALID_MESH_ROLES.has(myRole) ? myRole : "web";
  return `
Code.compiler_options(ignore_module_conflict: true)

unless Code.ensure_loaded?(PhxPage.VirtualEpmd) do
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
end

# Upgrade stock single-node Demo.BoardState in-memory (zero disk edits) if needed
if Process.whereis(Demo.BoardState) != nil and not function_exported?(Demo.BoardState, :cluster_aware?, 0) do
  stock_state = try do :sys.get_state(Demo.BoardState) rescue _ -> nil end
  if is_map(stock_state) and Map.has_key?(stock_state, :pids) and Map.has_key?(stock_state, :refs) do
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
  end
end

# Upgrade stock single-node Demo.Tasks in-memory (zero disk edits) so SQLite
# cluster members automatically read/write via the control primary over BEAM RPC
if Code.ensure_loaded?(Demo.Tasks) and
     Code.ensure_loaded?(Demo.Tasks.Task) and
     function_exported?(Demo.Tasks, :list_tasks, 0) and
     function_exported?(Demo.Tasks, :cycle_status, 1) and
     not function_exported?(Demo.Tasks, :cluster_aware?, 0) do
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
end

unless Code.ensure_loaded?(PhxPage.ClusterMesh) do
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
end

apply(PhxPage.ClusterMesh, :ensure_distributed, ["${shortName}", "${safeRole}"])
`;
}

// ----------------------------------------------------------------------------
// Lightweight Tidewave project_eval client (avoids loading full agent.js)
// ----------------------------------------------------------------------------

class ElixirToolError extends Error {
  constructor(message) {
    super(message);
    this.name = "ElixirToolError";
  }
}

export function createLightTidewaveEval({
  endpoint = "/__vm/4000/tidewave/mcp",
  fetchImpl = null,
  timeoutMs = TIDEWAVE_RPC_TIMEOUT_MS,
} = {}) {
  const doFetch = fetchImpl || (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);
  let initialized = false;
  let initPromise = null;
  let sessionId = null;
  let reqId = 1;

  async function rpc(method, params = {}) {
    if (!doFetch) throw new Error("fetch is unavailable for Tidewave eval");
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (sessionId) headers["Mcp-Session-Id"] = sessionId;

    const ac = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    if (ac && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        try { ac.abort(); } catch {}
      }, timeoutMs);
      timer.unref?.();
    }

    try {
      const res = await doFetch(endpoint, {
        method: "POST",
        headers,
        redirect: "error",
        ...(ac ? { signal: ac.signal } : {}),
        body: JSON.stringify({ jsonrpc: "2.0", id: reqId++, method, params }),
      });
      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) sessionId = sid;
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`Tidewave HTTP ${res.status}`);
      }
      const trimmed = text.trim();
      if (trimmed.startsWith("{")) {
        const json = JSON.parse(trimmed);
        if (json.error) throw new Error(json.error.message || "Tidewave RPC error");
        return json.result;
      }
      const lines = trimmed.split("\n").filter((l) => l.startsWith("data:"));
      if (lines.length) {
        const json = JSON.parse(lines[lines.length - 1].slice(5).trim());
        if (json.error) throw new Error(json.error.message || "Tidewave RPC error");
        return json.result;
      }
      return { raw: trimmed };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function unwrapToolResult(res) {
    const firstText =
      Array.isArray(res?.content) && typeof res.content[0]?.text === "string"
        ? res.content[0].text
        : "";
    if (res && res.isError) {
      throw new ElixirToolError(firstText || "Tidewave project_eval error");
    }
    if (/^"?\*\* \(([A-Za-z0-9_.]+Error|exit|throw)\)/.test(firstText.trim())) {
      throw new ElixirToolError(firstText.slice(0, 320));
    }
    return res;
  }

  async function ensureInitialized() {
    if (initialized) return;
    if (initPromise) return initPromise;
    initPromise = rpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "phx.page-mesh", version: "0.1.0" },
    })
      .then(() => {
        initialized = true;
      })
      .finally(() => {
        initPromise = null;
      });
    return initPromise;
  }

  async function evalElixir(code) {
    await ensureInitialized();
    try {
      return unwrapToolResult(
        await rpc("tools/call", { name: "project_eval", arguments: { code } })
      );
    } catch (err) {
      // Never wipe shared session or double-run Elixir on application-level tool errors
      if (err instanceof ElixirToolError || /^"?\*\* \(/.test(String(err?.message || "").trim())) {
        throw err;
      }
      initialized = false;
      sessionId = null;
      await ensureInitialized();
      return unwrapToolResult(
        await rpc("tools/call", { name: "project_eval", arguments: { code } })
      );
    }
  }

  function reset() {
    initialized = false;
    initPromise = null;
    sessionId = null;
  }

  return { evalElixir, reset };
}

function extractEvalText(res) {
  if (typeof res === "string") return res;
  if (Array.isArray(res?.content) && typeof res.content[0]?.text === "string") {
    return res.content[0].text;
  }
  return JSON.stringify(res || "");
}

function zeroizePeerSession(peer) {
  if (!peer) return;
  const sess = peer.session;
  if (sess) {
    try { sess.i2rKey?.fill?.(0); } catch {}
    try { sess.r2iKey?.fill?.(0); } catch {}
    try { sess.txKey?.fill?.(0); } catch {}
    try { sess.rxKey?.fill?.(0); } catch {}
  }
  peer.session = null;
  peer.pairCookie = "";
}

// ----------------------------------------------------------------------------
// DataChannel Framing (reuses p2p_protocol.js 16 KiB SCTP chunking)
// ----------------------------------------------------------------------------

function attachMeshDcFramer(dc, onPacket, onError) {
  const reassemblers = new Map();
  let nextSeqId = 1;

  const handleRaw = (raw) => {
    try {
      const frame = decodeFrame(raw);
      if (frame.type !== DC_FRAME_JSON && frame.type !== DC_FRAME_AEAD) {
        throw new Error(`Unexpected mesh DC frame type (${frame.type})`);
      }
      let entry = reassemblers.get(frame.streamId);
      if (!entry) {
        if (reassemblers.size >= 64) {
          throw new Error("Too many concurrent incomplete mesh frames");
        }
        const limit =
          frame.type === DC_FRAME_JSON
            ? MAX_MESH_HANDSHAKE_FRAME_BYTES
            : MAX_MESH_AEAD_FRAME_BYTES;
        entry = {
          type: frame.type,
          reasm: new ChunkReassembler(limit),
        };
        reassemblers.set(frame.streamId, entry);
      } else if (entry.type !== frame.type) {
        reassemblers.delete(frame.streamId);
        throw new Error("Mismatched mesh frame type on stream");
      }
      const full = entry.reasm.push(frame.payload, frame.fin);
      if (!full) return;
      reassemblers.delete(frame.streamId);
      if (entry.type === DC_FRAME_JSON) {
        onPacket({ kind: "json", data: JSON.parse(utf8Dec.decode(full)) });
      } else {
        onPacket({ kind: "aead", bytes: full });
      }
    } catch (err) {
      onError?.(err);
    }
  };

  dc.onmessage = (ev) => handleRaw(ev?.data ?? ev);

  return {
    async sendJson(obj) {
      const bytes = utf8Enc.encode(JSON.stringify(obj));
      const frames = encodeChunkedFrames(DC_FRAME_JSON, nextSeqId++, bytes);
      await sendFramesWithBackpressure(dc, frames);
    },
    async sendAead(aeadBytes) {
      const frames = encodeChunkedFrames(DC_FRAME_AEAD, nextSeqId++, aeadBytes);
      await sendFramesWithBackpressure(dc, frames);
    },
  };
}

// ----------------------------------------------------------------------------
// Cluster Mesh Manager Factory
// ----------------------------------------------------------------------------

export function createClusterMesh({
  getVm = null,
  evalElixir = null,
  tidewaveEndpoint = "/__vm/4000/tidewave/mcp",
  fetchImpl = null,
  RTCPeerConnectionImpl = null,
  sendNodeSignal = null,
  onMeshStateChange = null,
  onClusterPgChange = null,
  onSlotEnvChange = null,
  onStatusLog = null,
  onPeerPqcReady = null,
  onPeerDisconnected = null,
  signSlotEnvEpoch = null,
  verifySlotEnvEpoch = null,
  handshakeTimeoutMs = MESH_HANDSHAKE_TIMEOUT_MS,
  connectTimeoutMs = MESH_CONNECT_TIMEOUT_MS,
  reconnectDelaysMs = MESH_RECONNECT_DELAYS_MS,
  slotEnvWaitMs = 1500,
  deferBeamBootstrap = false,
  now = null,
} = {}) {
  const lightTidewave = evalElixir
    ? null
    : createLightTidewaveEval({ endpoint: tidewaveEndpoint, fetchImpl });

  const runElixir = evalElixir || ((code) => lightTidewave.evalElixir(code));
  const currentTimeMs = () => (typeof now === "function" ? now() : Date.now());

  let active = false;
  let meshGen = 0;
  let startGen = 0;
  let clusterId = null;
  let myNodeId = null;
  let myRole = "web";
  let myCert = null;
  let myNodeSecretKeyBytes = null;
  let expectedRootPubHash = "";
  let revocationListEpoch = 0;
  let revokedNodeIds = new Set();
  let iceServers = [];
  let knownTopologyPeerIds = new Set();
  let knownTopologyPeerRoles = new Map();

  let beamBootstrapped = false;
  let beamBootstrapTouched = false;
  let activeDeferBeamBootstrap = Boolean(deferBeamBootstrap);
  let lastBootstrapShortName = "";
  let beamBootstrapPromise = null;
  let beamRetryTimer = null;
  let beamRetryAttempt = 0;
  let localErlNode = "";

  // Phase 3: Cluster Shared PostgreSQL 17 provider & staged per-slot env state (over PQC AEAD)
  let localEffectiveSlot = "blue";
  let localPgProvider = null; // null | { dbName }
  let activeRemotePg = null; // null | { active: true, host: "127.0.0.1", port: 15432, dbName, providerNodeId, providerRole }
  let pgVsockListener = null;
  let pgTunnelPeer = null;
  let pgTunnelVm = null;
  let pgReconcileQueue = Promise.resolve();
  let slotEnvConfig = sanitizeSlotEnvConfig(null);
  let lastSlotEnvEpochTag = "";
  let lastSlotEnvEpochTagEpoch = -1;
  let slotEnvSignSeq = 0;
  let initialSlotEnvSynced = false;
  let slotEnvFallbackTimer = null;
  let slotEnvFallbackExpired = false;
  let localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };
  let tagCodeFrameHandler = null;
  let peerPqcReadyHandler = onPeerPqcReady;
  let peerDisconnectedHandler = onPeerDisconnected;

  // peerNodeId -> PeerLinkState
  const peers = new Map();
  // allocated local guest relay ports (19101..19132) -> peerNodeId
  const portToPeer = new Map();
  // Per-port relay start/stop serialization (prevents stale stop killing a new relay)
  const portOpQueues = new Map();
  // Per-peer Elixir prepare_peer / disconnect_peer serialization
  const peerBeamOpQueues = new Map();

  function log(line) {
    try {
      onStatusLog?.(line);
    } catch {}
  }

  function enqueuePortOp(port, fn) {
    const prev = portOpQueues.get(port) || Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    portOpQueues.set(port, next);
    const cleanup = () => {
      if (portOpQueues.get(port) === next) portOpQueues.delete(port);
    };
    next.then(cleanup, cleanup);
    return next;
  }

  function enqueuePeerBeamOp(peerNodeId, fn) {
    const prev = peerBeamOpQueues.get(peerNodeId) || Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    peerBeamOpQueues.set(peerNodeId, next);
    const cleanup = () => {
      if (peerBeamOpQueues.get(peerNodeId) === next) peerBeamOpQueues.delete(peerNodeId);
    };
    next.then(cleanup, cleanup);
    return next;
  }

  function isBeamBootstrapStaleError(textOrErr) {
    const msg = String(textOrErr?.message || textOrErr || "");
    return (
      msg.includes("PhxPage.ClusterMesh") ||
      msg.includes("UndefinedFunctionError") ||
      msg.includes("is not available") ||
      msg.includes("HTTP 502") ||
      msg.includes("HTTP 503") ||
      msg.includes(":terminating")
    );
  }

  function getRtcCtor() {
    const Ctor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
    if (!Ctor) throw new Error("RTCPeerConnection is not available");
    return Ctor;
  }

  function isActiveFor(cid, nid) {
    return active && clusterId === cid && myNodeId === nid;
  }

  function isPeerCertExpired(peer) {
    const exp = peer?.session?.peerCert?.expiresAt;
    return Number.isFinite(exp) && currentTimeMs() > exp;
  }

  function schedulePeerCertExpiry(peer) {
    if (peer.certExpiryTimer) {
      clearTimeout(peer.certExpiryTimer);
      peer.certExpiryTimer = null;
    }
    const exp = peer?.session?.peerCert?.expiresAt;
    if (!Number.isFinite(exp) || peer.closed) return;
    const remaining = exp - currentTimeMs();
    if (remaining <= 0) {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
      return;
    }
    const delay = Math.min(remaining + 50, MAX_TIMER_DELAY_MS);
    const myGen = meshGen;
    peer.certExpiryTimer = setTimeout(() => {
      peer.certExpiryTimer = null;
      if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
      schedulePeerCertExpiry(peer);
    }, delay);
    peer.certExpiryTimer.unref?.();
  }

  function getMeshStatus() {
    const peerStates = {};
    let pqcConnectedCount = 0;
    let beamLinkedCount = 0;
    for (const [pid, p] of peers.entries()) {
      peerStates[pid] = {
        nodeId: pid,
        pqcState: p.pqcState, // "connecting" | "handshaking" | "pqc_ready" | "beam_linked" | "closed"
        beamLinked: Boolean(p.beamLinked),
        erlNode: p.beamLinked ? erlNodeFullName(pid) : "",
        relayPort: p.relayPort || null,
        pgRole: p.pgAnnounced?.role || "",
        pgDbName: p.pgAnnounced?.dbName || "",
        slot: p.envState?.slot || "",
        appliedEnvEpoch: p.envState?.appliedEpoch ?? 0,
        stale: Boolean(p.envState?.stale),
        pgRemote: Boolean(p.envState?.pgRemoteNodeId),
        pgRemoteNodeId: p.envState?.pgRemoteNodeId || "",
        pgRemoteDbName: p.envState?.pgRemoteDbName || "",
      };
      if (p.pqcState === "pqc_ready" || p.pqcState === "beam_linked") {
        pqcConnectedCount += 1;
      }
      if (p.beamLinked) {
        beamLinkedCount += 1;
      }
    }
    const providers = [];
    if (localPgProvider && (myRole === "db" || myRole === "control") && myNodeId) {
      providers.push({
        nodeId: myNodeId,
        role: myRole,
        dbName: localPgProvider.dbName,
        isSelf: true,
      });
    }
    for (const [pid, p] of peers.entries()) {
      if (
        !p.closed &&
        (p.pqcState === "pqc_ready" || p.pqcState === "beam_linked") &&
        p.pgAnnounced &&
        !isPeerCertExpired(p)
      ) {
        providers.push({
          nodeId: pid,
          role: p.pgAnnounced.role,
          dbName: p.pgAnnounced.dbName,
          isSelf: false,
        });
      }
    }
    providers.sort((a, b) => {
      const rA = a.role === "db" ? 0 : 1;
      const rB = b.role === "db" ? 0 : 1;
      if (rA !== rB) return rA - rB;
      return a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0;
    });
    return {
      active,
      clusterId,
      beamReady: beamBootstrapped,
      erlNode: localErlNode,
      pqcConnectedCount,
      beamLinkedCount,
      localSlot: localEffectiveSlot,
      appliedEnvEpoch: localAppliedSlotEnv.epoch,
      appliedEnv: { ...localAppliedSlotEnv.env },
      appliedPgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId,
      localStale: isLocalEnvStale(),
      pg: {
        providing: Boolean(localPgProvider && (myRole === "db" || myRole === "control")),
        localDbName: localPgProvider?.dbName || "",
        remote: activeRemotePg ? { ...activeRemotePg } : null,
        providers,
      },
      slotEnvConfig: sanitizeSlotEnvConfig(slotEnvConfig),
      peers: peerStates,
    };
  }

  function emitMeshState() {
    try {
      onMeshStateChange?.(getMeshStatus());
    } catch {}
  }

  function allocateRelayPort(peerNodeId) {
    for (const [port, owner] of portToPeer.entries()) {
      if (owner === peerNodeId) return port;
    }
    for (let p = MESH_RELAY_PORT_MIN; p <= MESH_RELAY_PORT_MAX; p += 1) {
      if (!portToPeer.has(p)) {
        portToPeer.set(p, peerNodeId);
        return p;
      }
    }
    return null;
  }

  function releaseRelayPort(peerNodeId) {
    for (const [port, owner] of portToPeer.entries()) {
      if (owner === peerNodeId) {
        portToPeer.delete(port);
        return port;
      }
    }
    return null;
  }

  function triggerPrepareBeamForPeer(peer) {
    if (!peer || peer.closed || peers.get(peer.nodeId) !== peer) return;
    if (peer.preparingBeam || peer.localBeamReady) return;
    void prepareLocalBeamForPeer(peer).catch((err) => {
      if (peer.closed || peers.get(peer.nodeId) !== peer) return;
      log(`[cluster-mesh] Failed preparing BEAM link for ${peer.nodeId} (${err?.message || err})`);
      if (peer.prepareAttempt < 4) {
        const delay = reconnectDelaysMs[Math.min(peer.prepareAttempt, reconnectDelaysMs.length - 1)] || 2000;
        peer.prepareAttempt += 1;
        const myGen = meshGen;
        if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
        peer.beamConnectTimer = setTimeout(() => {
          peer.beamConnectTimer = null;
          if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
          triggerPrepareBeamForPeer(peer);
        }, delay);
        peer.beamConnectTimer.unref?.();
      }
    });
  }

  function scheduleBeamBootstrapRetry() {
    if (!active || beamBootstrapped || beamRetryTimer || beamRetryAttempt >= 8) return;
    const myGen = meshGen;
    const delay = reconnectDelaysMs[Math.min(beamRetryAttempt, reconnectDelaysMs.length - 1)] || 3000;
    beamRetryAttempt += 1;
    beamRetryTimer = setTimeout(() => {
      beamRetryTimer = null;
      if (myGen !== meshGen || !active || beamBootstrapped) return;
      void ensureGuestBeamBootstrapped().then((ok) => {
        if (!ok || myGen !== meshGen || !active) return;
        for (const peer of peers.values()) {
          if (!peer.closed && peer.pqcState === "pqc_ready" && !peer.localBeamReady) {
            triggerPrepareBeamForPeer(peer);
          }
        }
      });
    }, delay);
    beamRetryTimer.unref?.();
  }

  async function ensureGuestBeamBootstrapped() {
    if (!active || !myNodeId) return false;
    if (!BEAM_ROLES.has(myRole)) return false;
    if (beamBootstrapped) return true;
    if (beamBootstrapPromise) return beamBootstrapPromise;

    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm && !evalElixir) {
      scheduleBeamBootstrapRetry();
      return false;
    }

    const myGen = meshGen;
    const nodeIdSnapshot = myNodeId;
    let myPromise = null;
    myPromise = (async () => {
      try {
        const code = buildGuestMeshBootstrapElixir(nodeIdSnapshot, myRole);
        beamBootstrapTouched = true;
        lastBootstrapShortName = erlNodeShortName(nodeIdSnapshot);
        const bootRes = await runElixir(code);
        if (myGen !== meshGen || !active) return false;
        const expectedNode = erlNodeFullName(nodeIdSnapshot);
        const bootTxt = extractEvalText(bootRes);
        if (bootTxt.includes("** (")) {
          throw new Error(bootTxt.slice(0, 240));
        }
        if (
          bootRes !== undefined &&
          bootRes !== null &&
          !(typeof bootRes === "object" && Object.keys(bootRes).length === 0) &&
          !bootTxt.includes(`MESH_BOOT_OK:${expectedNode}`) &&
          !bootTxt.includes("ok")
        ) {
          throw new Error(`Unexpected BEAM bootstrap reply (${bootTxt.slice(0, 180)})`);
        }
        beamBootstrapped = true;
        beamRetryAttempt = 0;
        if (beamRetryTimer) {
          clearTimeout(beamRetryTimer);
          beamRetryTimer = null;
        }
        localErlNode = expectedNode;
        log(`[cluster-mesh] Distributed BEAM ready as ${localErlNode}`);
        emitMeshState();
        return true;
      } catch (err) {
        log(`[cluster-mesh] Guest BEAM bootstrap deferred (${err?.message || err})`);
        scheduleBeamBootstrapRetry();
        return false;
      } finally {
        if (myPromise && beamBootstrapPromise === myPromise) {
          beamBootstrapPromise = null;
        }
      }
    })();
    beamBootstrapPromise = myPromise;
    return myPromise;
  }

  async function startGuestVsockRelay(vm, port) {
    if (!isValidRelayPort(port)) {
      throw new Error("Invalid mesh relay port");
    }
    if (!vm || typeof vm.exec !== "function") return;
    const hexPort = port.toString(16).toUpperCase().padStart(4, "0");
    return await enqueuePortOp(port, async () => {
      const cmd = [
        `PIDFILE=/tmp/mesh_relay_${port}.pid`,
        `if [ -f "$PIDFILE" ]; then`,
        `  OLDPID=$(cat "$PIDFILE" 2>/dev/null || true)`,
        `  case "$OLDPID" in ''|*[!0-9]*) ;; *) kill "$OLDPID" 2>/dev/null || true; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$OLDPID" 2>/dev/null || break; sleep 0.03; done ;; esac`,
        `  rm -f "$PIDFILE"`,
        `fi`,
        `setsid /opt/phx/bin/llm-vsock-relay ${port} ${port} </dev/null >/tmp/mesh_relay_${port}.log 2>&1 &`,
        `PID=$!`,
        `echo "$PID" > "$PIDFILE"`,
        `READY=0`,
        `for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do`,
        `  kill -0 "$PID" 2>/dev/null || break`,
        `  if grep -q "0100007F:${hexPort} 00000000:0000 0A" /proc/net/tcp 2>/dev/null; then READY=1; break; fi`,
        `  sleep 0.04`,
        `done`,
        `[ "$READY" = "1" ]`,
      ].join("\n");
      const res = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 10_000 });
      if (res && typeof res.exitCode === "number" && res.exitCode !== 0) {
        throw new Error(`Guest relay ${port} failed (exit ${res.exitCode} ${res.stderr || ""})`);
      }
    });
  }

  async function stopGuestVsockRelay(vm, port) {
    if (!isValidRelayPort(port)) {
      return;
    }
    if (!vm || typeof vm.exec !== "function") return;
    return await enqueuePortOp(port, async () => {
      const cmd = [
        `PIDFILE=/tmp/mesh_relay_${port}.pid`,
        `if [ -f "$PIDFILE" ]; then`,
        `  OLDPID=$(cat "$PIDFILE" 2>/dev/null || true)`,
        `  case "$OLDPID" in ''|*[!0-9]*) ;; *) kill "$OLDPID" 2>/dev/null || true; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$OLDPID" 2>/dev/null || break; sleep 0.03; done ;; esac`,
        `  rm -f "$PIDFILE"`,
        `fi`,
      ].join("\n");
      await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 5000 }).catch(() => {});
    });
  }

  function closeStreamEntry(peer, streamId, { notifyRemote = false, gracefulDrain = false } = {}) {
    const entry = peer.streams.get(streamId);
    if (!entry) return;
    if (entry.openTimer) {
      clearTimeout(entry.openTimer);
      entry.openTimer = null;
    }
    if (gracefulDrain && !entry.closed && !entry.pending) {
      entry.remoteClosed = true;
      peer.streams.delete(streamId);
      try { entry.reader?.cancel?.().catch(() => {}); } catch {}
      entry.writeQueue
        .catch(() => {})
        .finally(() => {
          entry.closed = true;
          try { entry.writer?.close?.().catch(() => {}); } catch {}
          try { entry.conn?.close?.(); } catch {}
        });
      return;
    }
    peer.streams.delete(streamId);
    entry.closed = true;
    try { entry.reader?.cancel?.().catch(() => {}); } catch {}
    try { entry.writer?.close?.().catch(() => {}); } catch {}
    try { entry.conn?.close?.(); } catch {}
    if (notifyRemote) {
      sendMeshControlFrame(peer, MESH_MSG_CLOSE, streamId, 0, null);
    }
  }

  // Strictly encrypt INSIDE peer.sendQueue so PqcAeadChannel sequence allocation is atomic with wire send
  function enqueueEncryptedMeshFrame(peer, msgType, streamId, port, payload, entry = null) {
    if (!peer || !peer.channel || !peer.framer || peer.closed) {
      return Promise.resolve(false);
    }
    const plain = encodeMeshFrame(msgType, streamId, port, payload);
    const p = peer.sendQueue.then(async () => {
      if (peer.closed || !peer.channel || !peer.framer) return false;
      if (entry && entry.closed) return false;
      const aead = peer.channel.encrypt(plain);
      await peer.framer.sendAead(aead);
      return true;
    });
    peer.sendQueue = p.catch(() => {});
    return p;
  }

  function sendMeshControlFrame(peer, msgType, streamId, port, payload) {
    void enqueueEncryptedMeshFrame(peer, msgType, streamId, port, payload, null).catch(() => {});
  }

  function pumpTagCodeLane(peer) {
    if (
      !peer ||
      peer.closed ||
      !peer.channel ||
      !peer.framer ||
      !peer.dc ||
      peer.dc.readyState === "closed" ||
      peer.dc.readyState === "closing"
    ) {
      return;
    }
    const lane = peer.tagCodeLane;
    if (!lane || lane.queue.length === 0 || lane.inFlight >= 1) return;
    const buffered = Number(peer.dc.bufferedAmount) || 0;
    if (buffered > TAG_CODE_LANE_HIGH_WATER) {
      lane.waitingLowWater = true;
      try {
        const curThresh = Number(peer.dc.bufferedAmountLowThreshold) || 0;
        if (curThresh === 0 || curThresh > TAG_CODE_LANE_LOW_WATER) {
          peer.dc.bufferedAmountLowThreshold = TAG_CODE_LANE_LOW_WATER;
        }
      } catch {}
      // Re-read bufferedAmount immediately in case it drained below low-water before threshold armed
      const rechecked = Number(peer.dc.bufferedAmount) || 0;
      if (rechecked > TAG_CODE_LANE_LOW_WATER) {
        return;
      }
    }
    lane.waitingLowWater = false;
    const item = lane.queue.shift();
    lane.inFlight += 1;
    enqueueEncryptedMeshFrame(peer, item.msgType, item.streamId, TAG_CODE_PORT, item.payload, null)
      .then(
        (sent) => item.resolve(sent !== false),
        () => item.resolve(false)
      )
      .finally(() => {
        lane.inFlight = Math.max(0, lane.inFlight - 1);
        if (!peer.closed && lane.queue.length > 0) {
          Promise.resolve().then(() => pumpTagCodeLane(peer));
        }
      });
  }

  function enqueueTagCodeBulkFrame(peer, msgType, streamId, payload) {
    if (
      !peer ||
      peer.closed ||
      !peer.channel ||
      !peer.framer ||
      !peer.tagCodeLane ||
      !peer.dc ||
      peer.dc.readyState === "closed" ||
      peer.dc.readyState === "closing"
    ) {
      return Promise.resolve(false);
    }
    if (peer.tagCodeLane.queue.length >= MAX_TAG_CODE_LANE_QUEUE) {
      return Promise.resolve(false);
    }
    return new Promise((resolve) => {
      peer.tagCodeLane.queue.push({ msgType, streamId, payload, resolve });
      pumpTagCodeLane(peer);
    });
  }

  function isEligibleCodeSyncPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return false;
    if (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") return false;
    if (isPeerCertExpired(peer)) return false;
    return CODE_SYNC_ROLES.has(peer.session?.peerCert?.role);
  }

  function sendTagCodeFrame(peerId, msgType, streamId, payload, { bulk } = {}) {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return Promise.resolve(false);
    if (msgType < MESH_MSG_TAG_CODE_ANNOUNCE || msgType > MESH_MSG_TAG_CODE_REBASE_CMD) {
      return Promise.resolve(false);
    }
    const peer = peers.get(peerId);
    if (!isEligibleCodeSyncPeer(peer)) {
      return Promise.resolve(false);
    }
    const useBulkLane = bulk !== undefined ? Boolean(bulk) : TAG_CODE_BULK_TYPES.has(msgType);
    if (useBulkLane) {
      return enqueueTagCodeBulkFrame(peer, msgType, streamId >>> 0, payload);
    }
    return enqueueEncryptedMeshFrame(peer, msgType, streamId >>> 0, TAG_CODE_PORT, payload, null).then(
      (sent) => sent !== false,
      () => false
    );
  }

  function broadcastTagCodeFrame(msgType, payload, { filter = null, bulk } = {}) {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return Promise.resolve([]);
    if (msgType < MESH_MSG_TAG_CODE_ANNOUNCE || msgType > MESH_MSG_TAG_CODE_REBASE_CMD) {
      return Promise.resolve([]);
    }
    const sends = [];
    for (const peer of peers.values()) {
      if (!isEligibleCodeSyncPeer(peer)) continue;
      const peerInfo = {
        nodeId: peer.nodeId,
        role: peer.session.peerCert.role,
        variant: peer.session.peerCert.variant || "primary",
        pqcState: peer.pqcState,
      };
      if (typeof filter === "function" && !filter(peer.nodeId, peerInfo)) continue;
      sends.push(sendTagCodeFrame(peer.nodeId, msgType, 0, payload, { bulk }));
    }
    return Promise.all(sends);
  }

  function setTagCodeFrameHandler(fn) {
    tagCodeFrameHandler = typeof fn === "function" ? fn : null;
  }

  function setCodeSyncPeerHandlers({ onPeerPqcReady: onReady, onPeerDisconnected: onDisc } = {}) {
    if (onReady !== undefined) peerPqcReadyHandler = typeof onReady === "function" ? onReady : null;
    if (onDisc !== undefined) peerDisconnectedHandler = typeof onDisc === "function" ? onDisc : null;
  }

  function getCodeSyncPeers() {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return [];
    const out = [];
    for (const peer of peers.values()) {
      if (!isEligibleCodeSyncPeer(peer)) continue;
      out.push({
        nodeId: peer.nodeId,
        role: peer.session.peerCert.role,
        variant: peer.session.peerCert.variant || "primary",
        pqcState: peer.pqcState,
      });
    }
    return out;
  }

  function getTagCodeLaneStats(peerId) {
    const peer = peers.get(peerId);
    if (!peer || !peer.tagCodeLane) return null;
    return {
      queued: peer.tagCodeLane.queue.length,
      inFlight: peer.tagCodeLane.inFlight,
      waitingLowWater: peer.tagCodeLane.waitingLowWater,
    };
  }

  async function pumpConnToMesh(peer, streamId, entry) {
    try {
      while (!peer.closed && !entry.closed && !entry.remoteClosed) {
        const { value, done } = await entry.reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        for (let off = 0; off < bytes.byteLength; off += MAX_MESH_CHUNK_BYTES) {
          if (peer.closed || entry.closed || entry.remoteClosed) break;
          const chunk = bytes.subarray(off, Math.min(bytes.byteLength, off + MAX_MESH_CHUNK_BYTES));
          await enqueueEncryptedMeshFrame(peer, MESH_MSG_DATA, streamId, 0, chunk, entry);
        }
      }
    } catch {
    } finally {
      if (!entry.remoteClosed) {
        closeStreamEntry(peer, streamId, { notifyRemote: true });
      }
    }
  }

  function handleOutboundVsockStream(peer, targetPort, vsockConn) {
    if (peer.closed || !peer.channel || peer.pqcState === "closed" || isPeerCertExpired(peer)) {
      try { vsockConn.close?.(); } catch {}
      return;
    }
    if (peer.streams.size >= MAX_STREAMS_PER_PEER) {
      try { vsockConn.close?.(); } catch {}
      return;
    }
    const streamId = peer.nextStreamId;
    peer.nextStreamId = ((peer.nextStreamId + 2) >>> 0) || (peer.isInitiator ? 1 : 2);
    const entry = {
      streamId,
      targetPort,
      direction: "outbound",
      conn: vsockConn,
      reader: vsockConn.readable.getReader(),
      writer: vsockConn.writable.getWriter(),
      writeQueue: Promise.resolve(),
      queuedBytes: 0,
      pending: false,
      opened: false,
      closed: false,
      remoteClosed: false,
      openTimer: null,
    };
    entry.openTimer = setTimeout(() => {
      entry.openTimer = null;
      if (!entry.opened && !entry.closed) {
        closeStreamEntry(peer, streamId, { notifyRemote: true });
      }
    }, STREAM_OPEN_TIMEOUT_MS);
    entry.openTimer.unref?.();

    peer.streams.set(streamId, entry);
    sendMeshControlFrame(peer, MESH_MSG_OPEN, streamId, targetPort, null);
  }

  async function handleInboundOpen(peer, streamId, targetPort) {
    if (isPeerCertExpired(peer)) {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
      return;
    }
    const expectedRemoteParity = peer.isInitiator ? 0 : 1;
    if (
      !Number.isInteger(streamId) ||
      streamId <= 0 ||
      (streamId & 1) !== expectedRemoteParity ||
      peer.streams.has(streamId)
    ) {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    if (peer.streams.size >= MAX_STREAMS_PER_PEER) {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    if (!isMeshPortAllowedForPeer(myRole, peer.session?.peerCert, targetPort, {
      localPgShared: Boolean(localPgProvider),
    })) {
      log(`[cluster-mesh] Blocked disallowed port ${targetPort} from peer ${peer.nodeId}`);
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm || typeof vm.connect !== "function") {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }

    // Synchronously reserve stream slot BEFORE awaiting vm.connect (prevents TOCTOU cap bypass & collisions)
    const entry = {
      streamId,
      targetPort,
      direction: "inbound",
      conn: null,
      reader: null,
      writer: null,
      writeQueue: Promise.resolve(),
      queuedBytes: 0,
      pending: true,
      opened: false,
      closed: false,
      remoteClosed: false,
      openTimer: null,
    };
    peer.streams.set(streamId, entry);

    let sock;
    try {
      sock = await vm.connect(targetPort);
    } catch {
      if (peer.streams.get(streamId) === entry) peer.streams.delete(streamId);
      entry.closed = true;
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }

    if (peer.closed || entry.closed || peers.get(peer.nodeId) !== peer || peer.streams.get(streamId) !== entry) {
      try { sock.close?.(); } catch {}
      if (peer.streams.get(streamId) === entry) peer.streams.delete(streamId);
      return;
    }

    entry.conn = sock;
    entry.reader = sock.readable.getReader();
    entry.writer = sock.writable.getWriter();
    entry.pending = false;
    entry.opened = true;
    sendMeshControlFrame(peer, MESH_MSG_OPEN_OK, streamId, targetPort, null);
    void pumpConnToMesh(peer, streamId, entry);
  }

  async function prepareLocalBeamForPeer(peer) {
    if (peer.closed || !peer.session || peer.preparingBeam || peers.get(peer.nodeId) !== peer) return;
    if (!BEAM_ROLES.has(myRole) || !BEAM_ROLES.has(peer.session.peerCert?.role)) {
      return;
    }
    peer.preparingBeam = true;
    try {
      const okBoot = await ensureGuestBeamBootstrapped();
      if (!okBoot || peer.closed || peers.get(peer.nodeId) !== peer) return;

      const pairCookie = derivePairErlangCookie(peer.session);
      if (!PAIR_COOKIE_RE.test(pairCookie)) {
        throw new Error("Derived Erlang pair cookie failed format check");
      }
      peer.pairCookie = pairCookie;

      const relayPort = allocateRelayPort(peer.nodeId);
      if (!relayPort) {
        log(`[cluster-mesh] No free relay ports for peer ${peer.nodeId}`);
        return;
      }
      peer.relayPort = relayPort;

      const vm = typeof getVm === "function" ? getVm() : null;
      if (vm) {
        const listenFn =
          typeof vm?.vsock?.listen === "function"
            ? vm.vsock.listen.bind(vm.vsock)
            : typeof vm?.listen === "function"
              ? vm.listen.bind(vm)
              : null;
        if (listenFn) {
          try { peer.vsockListener?.close?.(); } catch {}
          peer.vsockListener = listenFn(relayPort, (conn) =>
            handleOutboundVsockStream(peer, ERLANG_DIST_PORT, conn)
          );
        }
        await startGuestVsockRelay(vm, relayPort);
      }
      if (peer.closed || peers.get(peer.nodeId) !== peer) return;

      const peerShort = erlNodeShortName(peer.nodeId);
      const rawPeerRole = peer.session?.peerCert?.role;
      const safePeerRole = VALID_MESH_ROLES.has(rawPeerRole) ? rawPeerRole : "web";
      await enqueuePeerBeamOp(peer.nodeId, async () => {
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        let prepRes;
        try {
          prepRes = await runElixir(
            `PhxPage.ClusterMesh.prepare_peer("${peerShort}", ${relayPort}, "${pairCookie}", "${safePeerRole}")`
          );
        } catch (err) {
          if (isBeamBootstrapStaleError(err)) {
            beamBootstrapped = false;
            localErlNode = "";
          }
          throw err;
        }
        const prepTxt = extractEvalText(prepRes);
        if (prepTxt.includes("** (")) {
          if (isBeamBootstrapStaleError(prepTxt)) {
            beamBootstrapped = false;
            localErlNode = "";
          }
          throw new Error(prepTxt.slice(0, 240));
        }
      });
      if (peer.closed || peers.get(peer.nodeId) !== peer) return;

      peer.localBeamReady = true;
      peer.prepareAttempt = 0;
      sendMeshControlFrame(peer, MESH_MSG_BEAM_READY, 0, ERLANG_DIST_PORT, null);
      void maybeConnectBeamNodes(peer);
    } finally {
      peer.preparingBeam = false;
    }
  }

  function scheduleBeamConnectRetry(peer, delayMs) {
    if (peer.closed || peers.get(peer.nodeId) !== peer || peer.beamLinked) return;
    if (peer.beamConnectAttempt >= 4) return;
    peer.beamConnectAttempt += 1;
    const myGen = meshGen;
    if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
    peer.beamConnectTimer = setTimeout(() => {
      peer.beamConnectTimer = null;
      if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer || peer.beamLinked) return;
      peer.beamConnectInFlight = false;
      void maybeConnectBeamNodes(peer);
    }, delayMs);
    peer.beamConnectTimer.unref?.();
  }

  async function maybeConnectBeamNodes(peer) {
    if (
      peer.closed ||
      peers.get(peer.nodeId) !== peer ||
      !peer.localBeamReady ||
      !peer.remoteBeamReady ||
      peer.beamLinked ||
      peer.beamConnectInFlight
    ) {
      return;
    }
    peer.beamConnectInFlight = true;
    const peerShort = erlNodeShortName(peer.nodeId);

    if (peer.isInitiator) {
      try {
        const res = await runElixir(`PhxPage.ClusterMesh.connect_peer("${peerShort}")`);
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        const txt = extractEvalText(res);
        const linked = txt.includes(`MESH_LINKED:${peerShort}`);
        peer.beamLinked = linked;
        if (linked) {
          peer.pqcState = "beam_linked";
          peer.beamConnectAttempt = 0;
          log(`[cluster-mesh] Erlang Node.connect linked with ${erlNodeFullName(peer.nodeId)}`);
          emitMeshState();
        } else {
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 800 * (peer.beamConnectAttempt + 1));
        }
      } catch (err) {
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        peer.beamConnectInFlight = false;
        log(`[cluster-mesh] Erlang Node.connect error (${err?.message || err})`);
        scheduleBeamConnectRetry(peer, 1200 * (peer.beamConnectAttempt + 1));
      }
    } else {
      const myGen = meshGen;
      if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
      peer.beamConnectTimer = setTimeout(async () => {
        peer.beamConnectTimer = null;
        if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
        try {
          const st = await runElixir(`PhxPage.ClusterMesh.status()`);
          if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
          const txt = extractEvalText(st);
          if (txt.includes(`${peerShort}@127.0.0.1`)) {
            peer.beamLinked = true;
            peer.pqcState = "beam_linked";
            peer.beamConnectAttempt = 0;
            log(`[cluster-mesh] Erlang node ${erlNodeFullName(peer.nodeId)} joined BEAM cluster`);
            emitMeshState();
            return;
          }
          const res2 = await runElixir(`PhxPage.ClusterMesh.connect_peer("${peerShort}")`);
          if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
          const txt2 = extractEvalText(res2);
          if (txt2.includes(`MESH_LINKED:${peerShort}`)) {
            peer.beamLinked = true;
            peer.pqcState = "beam_linked";
            peer.beamConnectAttempt = 0;
            log(`[cluster-mesh] Erlang Node.connect linked with ${erlNodeFullName(peer.nodeId)}`);
            emitMeshState();
            return;
          }
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 1000 * (peer.beamConnectAttempt + 1));
        } catch {
          if (myGen !== meshGen || peer.closed || peers.get(peer.nodeId) !== peer) return;
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 1500 * (peer.beamConnectAttempt + 1));
        }
      }, 650);
      peer.beamConnectTimer.unref?.();
    }
  }

  function sendPgAnnounceToPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return;
    if (myRole !== "db" && myRole !== "control") return;
    const msg = localPgProvider
      ? { active: true, dbName: localPgProvider.dbName }
      : { active: false };
    const payloadBytes = utf8Enc.encode(JSON.stringify(msg));
    sendMeshControlFrame(peer, MESH_MSG_PG_ANNOUNCE, 0, POSTGRES_MESH_PORT, payloadBytes);
  }

  function resolveSignedSlotEnvPayload(cfgSnapshot, myGen) {
    const epoch = cfgSnapshot.epoch;
    if (typeof signSlotEnvEpoch !== "function") {
      return { payloadBytes: utf8Enc.encode(JSON.stringify(cfgSnapshot)), isAsync: false };
    }
    if (lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === epoch) {
      return {
        payloadBytes: utf8Enc.encode(
          JSON.stringify({ ...cfgSnapshot, epochTag: lastSlotEnvEpochTag })
        ),
        isAsync: false,
      };
    }
    try {
      const signed = signSlotEnvEpoch(epoch);
      if (signed && typeof signed.then === "function") {
        const promise = signed
          .then((rawTag) => {
            const tag = sanitizeSlotEnvEpochTag(rawTag);
            if (myGen === meshGen && active && myRole === "control" && slotEnvConfig.epoch === epoch) {
              lastSlotEnvEpochTag = tag;
              lastSlotEnvEpochTagEpoch = tag ? epoch : -1;
            }
            const out = tag ? { ...cfgSnapshot, epochTag: tag } : cfgSnapshot;
            return utf8Enc.encode(JSON.stringify(out));
          })
          .catch(() => utf8Enc.encode(JSON.stringify(cfgSnapshot)));
        return { promise, isAsync: true };
      }
      const tag = sanitizeSlotEnvEpochTag(signed);
      if (myGen === meshGen && active && myRole === "control" && slotEnvConfig.epoch === epoch) {
        lastSlotEnvEpochTag = tag;
        lastSlotEnvEpochTagEpoch = tag ? epoch : -1;
      }
      const out = tag ? { ...cfgSnapshot, epochTag: tag } : cfgSnapshot;
      return { payloadBytes: utf8Enc.encode(JSON.stringify(out)), isAsync: false };
    } catch {
      return { payloadBytes: utf8Enc.encode(JSON.stringify(cfgSnapshot)), isAsync: false };
    }
  }

  function sendSlotEnvToPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return;
    if (!active || myRole !== "control") return;
    const myGen = meshGen;
    const seq = slotEnvSignSeq;
    const cfgSnapshot = sanitizeSlotEnvConfig(slotEnvConfig);
    const epoch = cfgSnapshot.epoch;
    const sendOne = (payloadBytes) => {
      if (myGen !== meshGen || !active || myRole !== "control") return;
      if (peer.closed || !peer.channel || peers.get(peer.nodeId) !== peer) return;
      if (seq !== slotEnvSignSeq || slotEnvConfig.epoch !== epoch) return;
      sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, payloadBytes);
    };
    const resolved = resolveSignedSlotEnvPayload(cfgSnapshot, myGen);
    if (resolved.isAsync) {
      void resolved.promise.then(sendOne);
    } else {
      sendOne(resolved.payloadBytes);
    }
  }

  function broadcastSlotEnvToPeers() {
    if (!active || myRole !== "control") return;
    const myGen = meshGen;
    const seq = ++slotEnvSignSeq;
    const cfgSnapshot = sanitizeSlotEnvConfig(slotEnvConfig);
    const epoch = cfgSnapshot.epoch;
    const sendAll = (payloadBytes) => {
      if (myGen !== meshGen || !active || myRole !== "control") return;
      if (seq !== slotEnvSignSeq || slotEnvConfig.epoch !== epoch) return;
      for (const peer of peers.values()) {
        if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
          sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, payloadBytes);
        }
      }
    };
    const resolved = resolveSignedSlotEnvPayload(cfgSnapshot, myGen);
    if (resolved.isAsync) {
      void resolved.promise.then(sendAll);
    } else {
      sendAll(resolved.payloadBytes);
    }
  }

  function envMapsEqual(a, b) {
    const ka = Object.keys(a || {});
    const kb = Object.keys(b || {});
    if (ka.length !== kb.length) return false;
    for (const k of ka) {
      if (a[k] !== b[k]) return false;
    }
    return true;
  }

  function getMySlotTargetConfig() {
    const slotKey = VALID_ENV_SLOTS.includes(localEffectiveSlot) ? localEffectiveSlot : "blue";
    return (
      slotEnvConfig?.slots?.[slotKey] || {
        pgProviderNodeId: "",
        env: {},
        stagedEpoch: 0,
        applyEpoch: 0,
      }
    );
  }

  function isLocalEnvStale() {
    if (!active || myRole === "db") return false;
    const cfg = getMySlotTargetConfig();
    return (cfg.stagedEpoch || 0) > (localAppliedSlotEnv.epoch || 0);
  }

  function sendNodeEnvStateToPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return;
    if (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") return;
    const seenEpoch = slotEnvConfig.epoch || 0;
    const seenEpochTag =
      lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === seenEpoch ? lastSlotEnvEpochTag : "";
    const msg = {
      slot: localEffectiveSlot,
      appliedEpoch: localAppliedSlotEnv.epoch || 0,
      seenEpoch,
      seenEpochTag,
      stale: isLocalEnvStale(),
      pgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId || "",
      envKeys: Object.keys(localAppliedSlotEnv.env || {}).sort(),
      pgRemoteNodeId: activeRemotePg?.providerNodeId || "",
      pgRemoteDbName: activeRemotePg?.dbName || "",
    };
    const payloadBytes = utf8Enc.encode(JSON.stringify(msg));
    sendMeshControlFrame(peer, MESH_MSG_NODE_ENV_STATE, 0, 0, payloadBytes);
  }

  function sendNodeEnvStateToPeers() {
    for (const peer of peers.values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        sendNodeEnvStateToPeer(peer);
      }
    }
  }

  function clearSlotEnvFallbackTimer() {
    if (slotEnvFallbackTimer) {
      clearTimeout(slotEnvFallbackTimer);
      slotEnvFallbackTimer = null;
    }
  }

  function hasPendingControlSlotEnv() {
    if (myRole === "control" || myRole === "db" || initialSlotEnvSynced || slotEnvFallbackExpired) {
      return false;
    }
    for (const [pid, role] of knownTopologyPeerRoles.entries()) {
      if (role === "control" && !revokedNodeIds.has(pid)) return true;
    }
    for (const peer of peers.values()) {
      if (peer.closed) continue;
      const certRole = peer.session?.peerCert?.role;
      if (certRole === "control") return true;
      if (!certRole && !knownTopologyPeerRoles.has(peer.nodeId)) return true;
    }
    for (const pid of knownTopologyPeerIds) {
      if (revokedNodeIds.has(pid)) continue;
      if (!peers.has(pid) && !knownTopologyPeerRoles.has(pid)) return true;
    }
    return false;
  }

  function pickBestRemotePgProvider() {
    if (!active || myRole === "db") return null;
    const explicitTarget = localAppliedSlotEnv.pgProviderNodeId || "";

    // If this slot explicitly pins itself to our own local PG provider, do NOT tunnel remotely
    if (explicitTarget && explicitTarget === myNodeId) {
      return null;
    }

    const candidates = [];
    for (const peer of peers.values()) {
      if (
        peer.closed ||
        (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") ||
        !peer.pgAnnounced ||
        isPeerCertExpired(peer)
      ) {
        continue;
      }
      const pRole = peer.pgAnnounced.role;
      if (pRole !== "db" && pRole !== "control") continue;
      if (myRole === "control" && pRole !== "db") continue;
      candidates.push({
        peer,
        providerNodeId: peer.nodeId,
        providerRole: pRole,
        dbName: peer.pgAnnounced.dbName,
      });
    }

    if (explicitTarget) {
      return candidates.find((c) => c.providerNodeId === explicitTarget) || null;
    }

    // Default progressive mode: if control is already co-hosting local PG 17, keep control uninterrupted
    // until user explicitly stages a dedicated DB node for a slot!
    if (myRole === "control" && localPgProvider) {
      return null;
    }

    if (candidates.length === 0) return null;
    // Prefer co-located control PG 17 when no slot override is set (keeps Blue uninterrupted when
    // a dedicated db node joins for Green staging); fall back to dedicated db node if control is not hosting PG.
    candidates.sort((a, b) => {
      const rankA = a.providerRole === "control" ? 0 : 1;
      const rankB = b.providerRole === "control" ? 0 : 1;
      if (rankA !== rankB) return rankA - rankB;
      return a.providerNodeId < b.providerNodeId ? -1 : a.providerNodeId > b.providerNodeId ? 1 : 0;
    });
    const best = candidates[0];
    if (myRole !== "control" && best.providerRole === "db" && hasPendingControlSlotEnv()) {
      if (!slotEnvFallbackTimer) {
        const myGen = meshGen;
        slotEnvFallbackTimer = setTimeout(() => {
          slotEnvFallbackTimer = null;
          if (myGen !== meshGen || !active) return;
          slotEnvFallbackExpired = true;
          void reconcileRemotePgProvider();
        }, Math.max(50, slotEnvWaitMs));
        slotEnvFallbackTimer.unref?.();
      }
      return null;
    }
    return best;
  }

  function closeRemotePgTunnelSync() {
    if (pgVsockListener) {
      try { pgVsockListener.close?.(); } catch {}
      pgVsockListener = null;
    }
    const prevPeer = pgTunnelPeer;
    const prevVm = pgTunnelVm;
    pgTunnelPeer = null;
    pgTunnelVm = null;
    if (prevPeer && !prevPeer.closed) {
      for (const [sid, entry] of Array.from(prevPeer.streams.entries())) {
        if (entry.direction === "outbound" && entry.targetPort === POSTGRES_MESH_PORT) {
          closeStreamEntry(prevPeer, sid, { notifyRemote: true, gracefulDrain: false });
        }
      }
    }
    return prevVm;
  }

  function emitClusterPgChange(info) {
    try {
      onClusterPgChange?.(info ? { ...info } : null);
    } catch {}
  }

  function emitSlotEnvChange({ apply = false, env = undefined, slot = undefined } = {}) {
    try {
      const cfg = getMySlotTargetConfig();
      const stale = isLocalEnvStale();
      const resolvedSlot = slot !== undefined ? slot : localEffectiveSlot;
      const resolvedEnv =
        env !== undefined
          ? { ...env }
          : apply
            ? { ...localAppliedSlotEnv.env }
            : { ...cfg.env };
      onSlotEnvChange?.({
        slot: resolvedSlot,
        epoch: slotEnvConfig.epoch,
        stagedEpoch: cfg.stagedEpoch || 0,
        applyEpoch: cfg.applyEpoch || 0,
        appliedEpoch: localAppliedSlotEnv.epoch || 0,
        apply: Boolean(apply),
        stale,
        pgProviderNodeId: apply ? localAppliedSlotEnv.pgProviderNodeId : cfg.pgProviderNodeId,
        env: resolvedEnv,
        appliedEnv: { ...localAppliedSlotEnv.env },
        appliedPgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId,
        allSlots: sanitizeSlotEnvConfig(slotEnvConfig),
      });
    } catch {}
  }

  function reconcileLocalSlotEnv() {
    if (!active) return false;
    clearSlotEnvFallbackTimer();
    if (myRole === "db") {
      initialSlotEnvSynced = true;
      sendNodeEnvStateToPeers();
      return false;
    }
    const cfg = getMySlotTargetConfig();
    const wasSynced = initialSlotEnvSynced;
    const shouldApplyNow =
      (!wasSynced && myRole !== "control") ||
      (wasSynced && localAppliedSlotEnv.slot !== localEffectiveSlot) ||
      (cfg.applyEpoch || 0) > (localAppliedSlotEnv.epoch || 0);

    initialSlotEnvSynced = true;

    if (shouldApplyNow) {
      const prev = localAppliedSlotEnv;
      const nextEpoch = cfg.stagedEpoch || 0;
      const changedEffective =
        prev.pgProviderNodeId !== cfg.pgProviderNodeId ||
        !envMapsEqual(prev.env, cfg.env) ||
        nextEpoch > prev.epoch ||
        (wasSynced && prev.slot !== localEffectiveSlot);

      localAppliedSlotEnv = {
        slot: localEffectiveSlot,
        epoch: nextEpoch,
        pgProviderNodeId: cfg.pgProviderNodeId,
        env: { ...cfg.env },
      };
      sendNodeEnvStateToPeers();
      let emittedApply = false;
      if (changedEffective && (nextEpoch > 0 || wasSynced)) {
        emitSlotEnvChange({ apply: true });
        emittedApply = true;
      }
      void reconcileRemotePgProvider();
      return emittedApply;
    }

    const stale = isLocalEnvStale();
    sendNodeEnvStateToPeers();
    if (stale) {
      emitSlotEnvChange({ apply: false });
    }
    return false;
  }

  function reconcileRemotePgProvider() {
    const myGen = meshGen;
    const next = pgReconcileQueue
      .catch(() => {})
      .then(async () => {
        if (myGen !== meshGen) return;
        const best = pickBestRemotePgProvider();
        const vm = typeof getVm === "function" ? getVm() : null;
        const slotEnv = { ...localAppliedSlotEnv.env };

        if (!best) {
          const hadActive = Boolean(activeRemotePg);
          const prevVm = closeRemotePgTunnelSync();
          activeRemotePg = null;
          if (prevVm) {
            await stopGuestVsockRelay(prevVm, PG_TUNNEL_LOCAL_PORT);
          } else if (vm) {
            await stopGuestVsockRelay(vm, PG_TUNNEL_LOCAL_PORT);
          }
          if (hadActive) {
            log("[cluster-mesh] Shared PostgreSQL 17 tunnel closed on 15432");
            emitClusterPgChange(null);
            sendNodeEnvStateToPeers();
            emitMeshState();
          }
          return;
        }

        const envFp = JSON.stringify(slotEnv);
        if (
          activeRemotePg &&
          activeRemotePg.providerNodeId === best.providerNodeId &&
          activeRemotePg.dbName === best.dbName &&
          pgTunnelPeer === best.peer &&
          pgTunnelVm === vm
        ) {
          if (activeRemotePg.envFp !== envFp || activeRemotePg.slot !== localEffectiveSlot) {
            activeRemotePg.slot = localEffectiveSlot;
            activeRemotePg.env = slotEnv;
            activeRemotePg.envFp = envFp;
            emitMeshState();
          }
          return;
        }

        const prevVm = closeRemotePgTunnelSync();
        if (prevVm && prevVm !== vm) {
          await stopGuestVsockRelay(prevVm, PG_TUNNEL_LOCAL_PORT);
        }

        if (vm) {
          const listenFn =
            typeof vm?.vsock?.listen === "function"
              ? vm.vsock.listen.bind(vm.vsock)
              : typeof vm?.listen === "function"
                ? vm.listen.bind(vm)
                : null;
          if (listenFn) {
            pgVsockListener = listenFn(PG_TUNNEL_LOCAL_PORT, (conn) =>
              handleOutboundVsockStream(best.peer, POSTGRES_MESH_PORT, conn)
            );
          }
          try {
            await startGuestVsockRelay(vm, PG_TUNNEL_LOCAL_PORT);
          } catch (err) {
            closeRemotePgTunnelSync();
            log(`[cluster-mesh] Failed starting PG 17 tunnel relay 15432 (${err?.message || err})`);
            return;
          }
        }

        if (
          myGen !== meshGen ||
          !active ||
          best.peer.closed ||
          peers.get(best.providerNodeId) !== best.peer
        ) {
          const staleVm = closeRemotePgTunnelSync();
          if (staleVm) await stopGuestVsockRelay(staleVm, PG_TUNNEL_LOCAL_PORT);
          return;
        }

        pgTunnelPeer = best.peer;
        pgTunnelVm = vm;
        activeRemotePg = {
          active: true,
          host: "127.0.0.1",
          port: PG_TUNNEL_LOCAL_PORT,
          dbName: best.dbName,
          providerNodeId: best.providerNodeId,
          providerRole: best.providerRole,
          slot: localEffectiveSlot,
          env: slotEnv,
          envFp,
        };
        log(
          `[cluster-mesh] Shared PostgreSQL 17 tunnel ready on 127.0.0.1:${PG_TUNNEL_LOCAL_PORT} -> ${best.providerNodeId} (${best.dbName})`
        );
        emitClusterPgChange(activeRemotePg);
        sendNodeEnvStateToPeers();
        emitMeshState();
      });
    pgReconcileQueue = next.catch(() => {});
    return next;
  }

  function setLocalPgProvider(info) {
    if (!info || !info.active) {
      const wasProviding = Boolean(localPgProvider);
      localPgProvider = null;
      for (const peer of peers.values()) {
        if (peer.closed) continue;
        for (const [sid, entry] of Array.from(peer.streams.entries())) {
          if (entry.direction === "inbound" && entry.targetPort === POSTGRES_MESH_PORT) {
            closeStreamEntry(peer, sid, { notifyRemote: true, gracefulDrain: false });
          }
        }
        if (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked") {
          sendPgAnnounceToPeer(peer);
        }
      }
      if (wasProviding) {
        log("[cluster-mesh] Stopped sharing local PostgreSQL 17 with cluster");
        emitMeshState();
      }
      void reconcileRemotePgProvider();
      return true;
    }

    if (!active || (myRole !== "db" && myRole !== "control")) {
      return false;
    }
    const dbName = typeof info.dbName === "string" ? info.dbName.trim() : "";
    if (!isValidClusterPgDbName(dbName)) {
      throw new Error("Invalid or reserved PostgreSQL database name for cluster provider");
    }
    const changed = !localPgProvider || localPgProvider.dbName !== dbName;
    localPgProvider = { dbName };
    for (const peer of peers.values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        sendPgAnnounceToPeer(peer);
      }
    }
    if (changed) {
      log(`[cluster-mesh] Sharing local PostgreSQL 17 (${dbName}) with authenticated cluster peers`);
      emitMeshState();
    }
    return true;
  }

  function stageSlotEnv(slot, { pgProviderNodeId = "", env = {} } = {}) {
    if (!active || myRole !== "control") return false;
    const cleanSlot = VALID_ENV_SLOTS.includes(slot) ? slot : "";
    if (!cleanSlot) return false;
    const nextEpoch = slotEnvConfig.epoch + 1;
    const nextCfg = sanitizeSlotEnvConfig(slotEnvConfig);
    nextCfg.epoch = nextEpoch;
    const rawProv = typeof pgProviderNodeId === "string" ? pgProviderNodeId.trim() : "";
    const prevSlot = nextCfg.slots[cleanSlot];
    nextCfg.slots[cleanSlot] = {
      pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
      env: sanitizeClusterSlotEnv(env),
      stagedEpoch: nextEpoch,
      applyEpoch: prevSlot.applyEpoch || 0,
    };
    slotEnvConfig = nextCfg;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function applySlotEnv(slot) {
    if (!active || myRole !== "control") return false;
    const cleanSlot = VALID_ENV_SLOTS.includes(slot) ? slot : "";
    if (!cleanSlot) return false;
    const nextEpoch = slotEnvConfig.epoch + 1;
    const nextCfg = sanitizeSlotEnvConfig(slotEnvConfig);
    nextCfg.epoch = nextEpoch;
    const prevSlot = nextCfg.slots[cleanSlot];
    const appliedEp = Math.max(prevSlot.stagedEpoch || 0, nextEpoch);
    nextCfg.slots[cleanSlot] = {
      ...prevSlot,
      env: { ...prevSlot.env },
      stagedEpoch: appliedEp,
      applyEpoch: appliedEp,
    };
    slotEnvConfig = nextCfg;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function setSlotEnvConfig(nextConfig) {
    if (!active || myRole !== "control") return false;
    const clean = sanitizeSlotEnvConfig(nextConfig);
    const prevSlots = slotEnvConfig.slots;
    const rawSlots = nextConfig?.slots || {};
    const mode = nextConfig?.mode === "stage" ? "stage" : "apply";
    const nextEpoch = Math.max(slotEnvConfig.epoch + 1, clean.epoch || 1);
    clean.epoch = nextEpoch;

    for (const slot of VALID_ENV_SLOTS) {
      const prev = prevSlots[slot];
      const next = clean.slots[slot];
      const rawEntry = rawSlots[slot];
      const hasExplicitEpochs =
        (Number.isSafeInteger(rawEntry?.stagedEpoch) && rawEntry.stagedEpoch > 0) ||
        (Number.isSafeInteger(rawEntry?.applyEpoch) && rawEntry.applyEpoch > 0);
      if (hasExplicitEpochs) {
        next.stagedEpoch = Math.min(nextEpoch, next.stagedEpoch);
        next.applyEpoch = Math.min(nextEpoch, next.applyEpoch);
        if (mode === "apply" && next.stagedEpoch > next.applyEpoch && !rawEntry?.applyEpoch && rawEntry?.stagedEpoch === undefined) {
          next.applyEpoch = next.stagedEpoch;
        }
      } else {
        const changed =
          prev.pgProviderNodeId !== next.pgProviderNodeId || !envMapsEqual(prev.env, next.env);
        if (changed) {
          next.stagedEpoch = nextEpoch;
          next.applyEpoch = mode === "stage" ? prev.applyEpoch || 0 : nextEpoch;
        } else {
          next.stagedEpoch = prev.stagedEpoch || 0;
          next.applyEpoch = prev.applyEpoch || 0;
        }
      }
    }

    slotEnvConfig = clean;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function restoreSlotEnvConfig(savedConfig, savedLocalApplied = null) {
    if (!active || myRole !== "control") return false;
    const clean = sanitizeSlotEnvConfig(savedConfig);
    if (clean.epoch < slotEnvConfig.epoch) return false;
    slotEnvConfig = clean;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    if (savedLocalApplied && typeof savedLocalApplied === "object") {
      const rawProv =
        typeof savedLocalApplied.pgProviderNodeId === "string"
          ? savedLocalApplied.pgProviderNodeId.trim()
          : "";
      localAppliedSlotEnv = {
        slot: VALID_ENV_SLOTS.includes(savedLocalApplied.slot)
          ? savedLocalApplied.slot
          : localEffectiveSlot,
        epoch:
          Number.isSafeInteger(savedLocalApplied.epoch) && savedLocalApplied.epoch >= 0
            ? savedLocalApplied.epoch
            : 0,
        pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
        env: sanitizeClusterSlotEnv(savedLocalApplied.env),
      };
    }
    broadcastSlotEnvToPeers();
    const didEmitApply = reconcileLocalSlotEnv();
    if (
      !didEmitApply &&
      (Object.keys(localAppliedSlotEnv.env).length > 0 ||
        Boolean(localAppliedSlotEnv.pgProviderNodeId))
    ) {
      emitSlotEnvChange({
        apply: true,
        env: { ...localAppliedSlotEnv.env },
        slot: localEffectiveSlot,
      });
      void reconcileRemotePgProvider();
    }
    emitMeshState();
    return true;
  }

  function setLocalEffectiveSlot(slot) {
    const clean = VALID_ENV_SLOTS.includes(slot) ? slot : "blue";
    if (clean === localEffectiveSlot) return;
    localEffectiveSlot = clean;
    if (active && (myRole === "control" || initialSlotEnvSynced)) {
      reconcileLocalSlotEnv();
      emitMeshState();
    }
  }

  function handlePgAnnounce(peer, payload) {
    const peerRole = peer.session?.peerCert?.role;
    if (peerRole !== "db" && peerRole !== "control") {
      log(`[cluster-mesh] Ignored unauthorized PG announce from ${peer.nodeId} (${peerRole || "unknown"})`);
      return;
    }
    if (myRole === "db") return;
    if (myRole === "control" && peerRole !== "db") return;
    if (!payload || payload.byteLength > 512) return;

    let msg;
    try {
      msg = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.active === true) {
      if (typeof msg.dbName !== "string" || !isValidClusterPgDbName(msg.dbName)) {
        log(`[cluster-mesh] Ignored invalid or reserved dbName in PG announce from ${peer.nodeId}`);
        return;
      }
      peer.pgAnnounced = { dbName: msg.dbName, role: peerRole };
    } else {
      peer.pgAnnounced = null;
    }
    emitMeshState();
    void reconcileRemotePgProvider();
  }

  function handleSlotEnvMsg(peer, payload) {
    // ONLY verified ML-DSA-87 control plane nodes may distribute staged slot env config
    const peerRole = peer.session?.peerCert?.role;
    if (peerRole !== "control") {
      log(`[cluster-mesh] Ignored unauthorized slot env config from ${peer.nodeId} (${peerRole || "unknown"})`);
      return;
    }
    if (!payload || payload.byteLength > 16 * 1024) return;
    let raw;
    try {
      raw = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    const clean = sanitizeSlotEnvConfig(raw);
    const cleanTag = sanitizeSlotEnvEpochTag(raw?.epochTag);
    if (clean.epoch < slotEnvConfig.epoch) {
      sendNodeEnvStateToPeer(peer);
      return;
    }
    if (initialSlotEnvSynced && clean.epoch === slotEnvConfig.epoch) {
      if (cleanTag && lastSlotEnvEpochTagEpoch !== clean.epoch) {
        lastSlotEnvEpochTag = cleanTag;
        lastSlotEnvEpochTagEpoch = clean.epoch;
      }
      sendNodeEnvStateToPeer(peer);
      return;
    }
    slotEnvConfig = clean;
    lastSlotEnvEpochTag = cleanTag;
    lastSlotEnvEpochTagEpoch = cleanTag ? clean.epoch : -1;
    reconcileLocalSlotEnv();
    emitMeshState();
  }

  function handleNodeEnvState(peer, payload) {
    if (!payload || payload.byteLength > 4096) return;
    let msg;
    try {
      msg = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
    const slot = typeof msg.slot === "string" && VALID_ENV_SLOTS.includes(msg.slot) ? msg.slot : "";
    const appliedEpoch =
      Number.isSafeInteger(msg.appliedEpoch) && msg.appliedEpoch >= 0 ? msg.appliedEpoch : 0;
    const seenEpoch =
      Number.isSafeInteger(msg.seenEpoch) && msg.seenEpoch >= 0 ? msg.seenEpoch : 0;
    const seenEpochTag = sanitizeSlotEnvEpochTag(msg.seenEpochTag);
    const stale = Boolean(msg.stale);
    const rawProvId = typeof msg.pgProviderNodeId === "string" ? msg.pgProviderNodeId.trim() : "";
    const pgProviderNodeId = rawProvId && NODE_ID_RE.test(rawProvId) ? rawProvId : "";
    const envKeys = [];
    if (Array.isArray(msg.envKeys)) {
      for (const k of msg.envKeys) {
        if (envKeys.length >= MAX_SLOT_ENV_VARS) break;
        if (typeof k === "string" && CLUSTER_ENV_KEY_RE.test(k) && !isReservedRuntimeEnvKey(k)) {
          envKeys.push(k);
        }
      }
    }
    const rawPgId = typeof msg.pgRemoteNodeId === "string" ? msg.pgRemoteNodeId.trim() : "";
    const pgRemoteNodeId = rawPgId && NODE_ID_RE.test(rawPgId) ? rawPgId : "";
    const rawPgDb = typeof msg.pgRemoteDbName === "string" ? msg.pgRemoteDbName.trim() : "";
    const pgRemoteDbName = rawPgDb && isValidClusterPgDbName(rawPgDb) ? rawPgDb : "";
    peer.envState = {
      slot,
      appliedEpoch,
      seenEpoch,
      stale,
      pgProviderNodeId,
      envKeys,
      pgRemoteNodeId,
      pgRemoteDbName,
    };
    const peerRole = peer.session?.peerCert?.role || "";
    if (
      myRole === "control" &&
      peerRole !== "db" &&
      VALID_MESH_ROLES.has(peerRole) &&
      typeof verifySlotEnvEpoch === "function" &&
      Number.isSafeInteger(seenEpoch) &&
      seenEpoch > slotEnvConfig.epoch &&
      seenEpoch <= MAX_SLOT_ENV_EPOCH &&
      seenEpochTag
    ) {
      const myGen = meshGen;
      const candidateEpoch = seenEpoch;
      const candidateTag = seenEpochTag;
      const adoptVerifiedEpoch = (verified) => {
        if (verified !== true) return;
        if (myGen !== meshGen || !active || myRole !== "control") return;
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        if (candidateEpoch <= slotEnvConfig.epoch || candidateEpoch > MAX_SLOT_ENV_EPOCH) return;
        slotEnvConfig = {
          ...slotEnvConfig,
          epoch: candidateEpoch,
        };
        lastSlotEnvEpochTag = candidateTag;
        lastSlotEnvEpochTagEpoch = candidateEpoch;
        emitMeshState();
      };
      try {
        const res = verifySlotEnvEpoch(candidateEpoch, candidateTag);
        if (res && typeof res.then === "function") {
          void res.then(adoptVerifiedEpoch).catch(() => {});
        } else {
          adoptVerifiedEpoch(res);
        }
      } catch {}
    }
    emitMeshState();
  }

  function handleMeshAeadBytes(peer, aeadBytes) {
    if (peer.closed || !peer.channel || peers.get(peer.nodeId) !== peer) return;
    if (isPeerCertExpired(peer)) {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
      return;
    }
    let plain;
    try {
      plain = peer.channel.decrypt(aeadBytes);
    } catch {
      log(`[cluster-mesh] AEAD verification failed for ${peer.nodeId}; tearing down link`);
      teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false });
      return;
    }
    const { msgType, streamId, port, payload } = decodeMeshFrame(plain);

    if (msgType === MESH_MSG_BEAM_READY) {
      peer.remoteBeamReady = true;
      // If remote rebootstrapped its guest BEAM (e.g., Phoenix reload), allow re-connecting
      if (peer.beamLinked) {
        peer.beamLinked = false;
        peer.pqcState = "pqc_ready";
        emitMeshState();
      }
      peer.beamConnectInFlight = false;
      peer.beamConnectAttempt = 0;
      void maybeConnectBeamNodes(peer);
      return;
    }

    if (msgType === MESH_MSG_PG_ANNOUNCE) {
      handlePgAnnounce(peer, payload);
      return;
    }

    if (msgType === MESH_MSG_SLOT_ENV) {
      handleSlotEnvMsg(peer, payload);
      return;
    }

    if (msgType === MESH_MSG_NODE_ENV_STATE) {
      handleNodeEnvState(peer, payload);
      return;
    }

    if (msgType >= MESH_MSG_TAG_CODE_ANNOUNCE && msgType <= MESH_MSG_TAG_CODE_REBASE_CMD) {
      const peerRole = peer.session?.peerCert?.role;
      // Strict db role exclusion before any payload parsing
      if (!CODE_SYNC_ROLES.has(myRole) || !CODE_SYNC_ROLES.has(peerRole)) {
        return;
      }
      try {
        tagCodeFrameHandler?.({
          peerId: peer.nodeId,
          peerRole,
          peerVariant: peer.session?.peerCert?.variant || "primary",
          msgType,
          streamId,
          port,
          payload,
        });
      } catch {}
      return;
    }

    if (msgType === MESH_MSG_OPEN) {
      void handleInboundOpen(peer, streamId, port);
      return;
    }

    if (msgType === MESH_MSG_OPEN_OK) {
      const expectedLocalParity = peer.isInitiator ? 1 : 0;
      if ((streamId & 1) !== expectedLocalParity) return;
      const entry = peer.streams.get(streamId);
      if (!entry || entry.closed || entry.pending || entry.opened) return;
      if (entry.openTimer) {
        clearTimeout(entry.openTimer);
        entry.openTimer = null;
      }
      entry.opened = true;
      void pumpConnToMesh(peer, streamId, entry);
      return;
    }

    if (msgType === MESH_MSG_OPEN_ERR) {
      closeStreamEntry(peer, streamId, { notifyRemote: false, gracefulDrain: false });
      return;
    }

    if (msgType === MESH_MSG_CLOSE) {
      closeStreamEntry(peer, streamId, { notifyRemote: false, gracefulDrain: true });
      return;
    }

    if (msgType === MESH_MSG_DATA) {
      const entry = peer.streams.get(streamId);
      if (!entry || entry.closed || entry.pending || entry.remoteClosed) return;
      if (entry.queuedBytes + payload.byteLength > MAX_STREAM_WRITE_QUEUE_BYTES) {
        log(`[cluster-mesh] Stream ${streamId} write buffer exceeded limit; closing stream`);
        closeStreamEntry(peer, streamId, { notifyRemote: true });
        return;
      }
      const chunkCopy = new Uint8Array(payload.byteLength);
      chunkCopy.set(payload);
      entry.queuedBytes += chunkCopy.byteLength;
      entry.writeQueue = entry.writeQueue
        .then(() => {
          if (peer.closed || entry.closed) return;
          return entry.writer.write(chunkCopy);
        })
        .catch(() => {
          closeStreamEntry(peer, streamId, { notifyRemote: true });
        })
        .finally(() => {
          entry.queuedBytes = Math.max(0, entry.queuedBytes - chunkCopy.byteLength);
        });
    }
  }

  function teardownPeer(
    peerNodeId,
    { expectedPeer = null, scheduleReconnect = false, disconnectBeam = true } = {}
  ) {
    const peer = peers.get(peerNodeId);
    if (!peer) return;
    if (expectedPeer && peer !== expectedPeer) return;

    const wasPqcReady = peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked";
    peers.delete(peerNodeId);
    peer.closed = true;
    peer.pqcState = "closed";
    peer.beamLinked = false;
    if (peer.tagCodeLane) {
      if (peer.dc && peer.tagCodeLane.onBufferedAmountLow) {
        try {
          peer.dc.removeEventListener?.("bufferedamountlow", peer.tagCodeLane.onBufferedAmountLow);
        } catch {}
        peer.tagCodeLane.onBufferedAmountLow = null;
      }
      const pending = peer.tagCodeLane.queue.splice(0);
      for (const item of pending) {
        try { item.resolve(false); } catch {}
      }
      peer.tagCodeLane.inFlight = 0;
      peer.tagCodeLane.waitingLowWater = false;
    }
    const hadPgAnnouncement = Boolean(peer.pgAnnounced || pgTunnelPeer === peer);
    peer.pgAnnounced = null;
    peer.envState = null;

    if (peer.connectTimer) {
      clearTimeout(peer.connectTimer);
      peer.connectTimer = null;
    }
    if (peer.handshakeTimer) {
      clearTimeout(peer.handshakeTimer);
      peer.handshakeTimer = null;
    }
    if (peer.beamConnectTimer) {
      clearTimeout(peer.beamConnectTimer);
      peer.beamConnectTimer = null;
    }
    if (peer.certExpiryTimer) {
      clearTimeout(peer.certExpiryTimer);
      peer.certExpiryTimer = null;
    }
    if (peer.reconnectTimer) {
      clearTimeout(peer.reconnectTimer);
      peer.reconnectTimer = null;
    }

    for (const sid of Array.from(peer.streams.keys())) {
      closeStreamEntry(peer, sid, { notifyRemote: false, gracefulDrain: false });
    }
    try { peer.vsockListener?.close?.(); } catch {}
    peer.vsockListener = null;

    if (peer.dc) {
      try {
        peer.dc.onopen = null;
        peer.dc.onmessage = null;
        peer.dc.onclose = null;
        peer.dc.onerror = null;
        peer.dc.close();
      } catch {}
      peer.dc = null;
    }
    if (peer.pc) {
      try {
        peer.pc.onicecandidate = null;
        peer.pc.onconnectionstatechange = null;
        peer.pc.ondatachannel = null;
        peer.pc.close();
      } catch {}
      peer.pc = null;
    }

    try { peer.channel?.destroy?.(); } catch {}
    peer.channel = null;
    zeroizePeerSession(peer);

    const freedPort = releaseRelayPort(peerNodeId);
    const vm = typeof getVm === "function" ? getVm() : null;
    if (freedPort && vm) {
      void stopGuestVsockRelay(vm, freedPort);
    }
    if (disconnectBeam && beamBootstrapped) {
      try {
        const peerShort = erlNodeShortName(peerNodeId);
        void enqueuePeerBeamOp(peerNodeId, async () => {
          await runElixir(`PhxPage.ClusterMesh.disconnect_peer("${peerShort}")`).catch(() => {});
        });
      } catch {}
    }

    emitMeshState();
    if (wasPqcReady) {
      try {
        peerDisconnectedHandler?.(peerNodeId);
      } catch {}
    }
    if (hadPgAnnouncement) {
      void reconcileRemotePgProvider();
    }

    if (
      scheduleReconnect &&
      active &&
      knownTopologyPeerIds.has(peerNodeId) &&
      !revokedNodeIds.has(peerNodeId) &&
      myNodeId &&
      myNodeId < peerNodeId
    ) {
      const attempt = (peer.reconnectAttempt || 0) + 1;
      const delay = reconnectDelaysMs[Math.min(attempt - 1, reconnectDelaysMs.length - 1)] || 3000;
      const myGen = meshGen;
      const timer = setTimeout(() => {
        if (myGen !== meshGen || !active) return;
        if (!knownTopologyPeerIds.has(peerNodeId) || revokedNodeIds.has(peerNodeId)) return;
        if (!peers.has(peerNodeId)) {
          startPeerConnection(peerNodeId, { isInitiator: true, reconnectAttempt: attempt });
        }
      }, delay);
      timer.unref?.();
    }
  }

  function countUnknownPendingPeers() {
    let n = 0;
    for (const [pid, p] of peers.entries()) {
      if (!knownTopologyPeerIds.has(pid) && (p.pqcState === "connecting" || p.pqcState === "handshaking")) {
        n += 1;
      }
    }
    return n;
  }

  function startPeerConnection(peerNodeId, { isInitiator, reconnectAttempt = 0 }) {
    if (!active || !clusterId || !myNodeId || !myCert || !myNodeSecretKeyBytes) return null;
    if (peerNodeId === myNodeId || revokedNodeIds.has(peerNodeId)) return null;
    if (peers.has(peerNodeId)) return peers.get(peerNodeId);
    if (peers.size >= MAX_MESH_PEERS) return null;

    const RtcCtor = getRtcCtor();
    const pc = new RtcCtor({ iceServers });
    const peer = {
      nodeId: peerNodeId,
      isInitiator,
      reconnectAttempt,
      pc,
      dc: null,
      framer: null,
      handshake: null,
      session: null,
      channel: null,
      pqcState: "connecting",
      beamLinked: false,
      localBeamReady: false,
      remoteBeamReady: false,
      preparingBeam: false,
      prepareAttempt: 0,
      beamConnectInFlight: false,
      beamConnectAttempt: 0,
      relayPort: null,
      vsockListener: null,
      pairCookie: "",
      pgAnnounced: null,
      envState: null,
      remoteDescSet: false,
      pendingCandidates: [],
      streams: new Map(),
      nextStreamId: isInitiator ? 1 : 2,
      sendQueue: Promise.resolve(),
      tagCodeLane: {
        queue: [],
        inFlight: 0,
        waitingLowWater: false,
        onBufferedAmountLow: null,
      },
      connectTimer: null,
      handshakeTimer: null,
      beamConnectTimer: null,
      certExpiryTimer: null,
      reconnectTimer: null,
      closed: false,
    };
    peers.set(peerNodeId, peer);

    const connTimeout = knownTopologyPeerIds.has(peerNodeId)
      ? connectTimeoutMs
      : Math.min(connectTimeoutMs, 8000);
    peer.connectTimer = setTimeout(() => {
      peer.connectTimer = null;
      if (!peer.closed && peers.get(peerNodeId) === peer && peer.pqcState === "connecting") {
        log(`[cluster-mesh] WebRTC connect timed out for ${peerNodeId}`);
        teardownPeer(peerNodeId, { expectedPeer: peer, scheduleReconnect: true, disconnectBeam: false });
      }
    }, connTimeout);
    peer.connectTimer.unref?.();

    emitMeshState();

    const attachDc = (dc) => {
      if (peer.closed || peer.dc || peers.get(peer.nodeId) !== peer) return;
      peer.dc = dc;
      dc.binaryType = "arraybuffer";
      try {
        dc.bufferedAmountLowThreshold = TAG_CODE_LANE_LOW_WATER;
      } catch {}
      const onLow = () => pumpTagCodeLane(peer);
      peer.tagCodeLane.onBufferedAmountLow = onLow;
      try {
        dc.addEventListener?.("bufferedamountlow", onLow);
      } catch {}

      const framer = attachMeshDcFramer(
        dc,
        async (packet) => {
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          try {
            if (packet.kind === "json") {
              if (peer.pqcState !== "handshaking") {
                throw new Error("Unexpected JSON packet after PQC handshake");
              }
              const msg = packet.data;
              if (peer.isInitiator) {
                const { message: finishMsg, session } = peer.handshake.handleHelloAck(msg);
                if (session.peerNodeId !== peer.nodeId) {
                  throw new Error("Peer certificate nodeId mismatch");
                }
                if (revokedNodeIds.has(session.peerNodeId)) {
                  throw new Error("Peer node is revoked");
                }
                peer.session = session;
                peer.channel = session.channel;
                peer.pqcState = "pqc_ready";
                if (peer.handshakeTimer) {
                  clearTimeout(peer.handshakeTimer);
                  peer.handshakeTimer = null;
                }
                await framer.sendJson(finishMsg);
                if (peer.closed || peers.get(peer.nodeId) !== peer) return;
                schedulePeerCertExpiry(peer);
                log(`[cluster-mesh] PQC mutual auth verified with ${peer.nodeId}`);
                if (myRole === "control") {
                  sendSlotEnvToPeer(peer);
                }
                if (localPgProvider && (myRole === "db" || myRole === "control")) {
                  sendPgAnnounceToPeer(peer);
                }
                sendNodeEnvStateToPeer(peer);
                emitMeshState();
                if (CODE_SYNC_ROLES.has(myRole) && CODE_SYNC_ROLES.has(peer.session?.peerCert?.role)) {
                  try {
                    peerPqcReadyHandler?.({
                      nodeId: peer.nodeId,
                      role: peer.session.peerCert.role,
                      variant: peer.session.peerCert.variant || "primary",
                    });
                  } catch {}
                }
                triggerPrepareBeamForPeer(peer);
              } else {
                if (msg?.t === "pqc_hello") {
                  const ack = peer.handshake.handleHello(msg);
                  await framer.sendJson(ack);
                } else if (msg?.t === "pqc_finish") {
                  const session = peer.handshake.handleFinish(msg);
                  if (session.peerNodeId !== peer.nodeId) {
                    throw new Error("Peer certificate nodeId mismatch");
                  }
                  if (revokedNodeIds.has(session.peerNodeId)) {
                    throw new Error("Peer node is revoked");
                  }
                  peer.session = session;
                  peer.channel = session.channel;
                  peer.pqcState = "pqc_ready";
                  if (peer.handshakeTimer) {
                    clearTimeout(peer.handshakeTimer);
                    peer.handshakeTimer = null;
                  }
                  schedulePeerCertExpiry(peer);
                  log(`[cluster-mesh] PQC mutual auth verified with ${peer.nodeId}`);
                  if (myRole === "control") {
                    sendSlotEnvToPeer(peer);
                  }
                  if (localPgProvider && (myRole === "db" || myRole === "control")) {
                    sendPgAnnounceToPeer(peer);
                  }
                  sendNodeEnvStateToPeer(peer);
                  emitMeshState();
                  if (CODE_SYNC_ROLES.has(myRole) && CODE_SYNC_ROLES.has(peer.session?.peerCert?.role)) {
                    try {
                      peerPqcReadyHandler?.({
                        nodeId: peer.nodeId,
                        role: peer.session.peerCert.role,
                        variant: peer.session.peerCert.variant || "primary",
                      });
                    } catch {}
                  }
                  triggerPrepareBeamForPeer(peer);
                } else {
                  throw new Error("Unexpected PQC handshake frame");
                }
              }
              return;
            }

            if (packet.kind === "aead") {
              if (!peer.channel) {
                throw new Error("Received AEAD frame before PQC handshake completed");
              }
              handleMeshAeadBytes(peer, packet.bytes);
            }
          } catch (err) {
            log(`[cluster-mesh] PQC mesh error with ${peer.nodeId} (${err?.message || err})`);
            teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false });
          }
        },
        (err) => {
          log(`[cluster-mesh] Mesh framer error with ${peer.nodeId} (${err?.message || err})`);
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
        }
      );
      peer.framer = framer;

      const onDcOpen = async () => {
        if (peer.closed || peers.get(peer.nodeId) !== peer) return;
        if (peer.connectTimer) {
          clearTimeout(peer.connectTimer);
          peer.connectTimer = null;
        }
        peer.pqcState = "handshaking";
        emitMeshState();
        peer.handshakeTimer = setTimeout(() => {
          if (!peer.closed && peers.get(peer.nodeId) === peer && peer.pqcState === "handshaking") {
            log(`[cluster-mesh] PQC handshake timed out for ${peer.nodeId}`);
            teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
          }
        }, handshakeTimeoutMs);
        peer.handshakeTimer.unref?.();

        // Cumulative revocation relies on revokedNodeIds + cert expiry + 512-bit root pin
        // (minEpoch stays 0 so revoking Node C never locks out healthy Nodes A & B!)
        const hsOpts = {
          clusterId,
          nodeSecretKeyBytes: myNodeSecretKeyBytes,
          cert: myCert,
          mode: "peer",
          minEpoch: 0,
          revokedNodeIds,
          expectedRootPubHash,
          now: currentTimeMs,
        };
        if (peer.isInitiator) {
          peer.handshake = new PqcHandshakeInitiator(hsOpts);
          const hello = peer.handshake.createHello();
          await framer.sendJson(hello);
        } else {
          peer.handshake = new PqcHandshakeResponder(hsOpts);
        }
      };

      dc.onopen = () => {
        void onDcOpen().catch((err) => {
          log(`[cluster-mesh] Handshake start failed (${err?.message || err})`);
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
        });
      };
      dc.onclose = () => {
        teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
      };
      dc.onerror = () => {
        teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true });
      };
      if (dc.readyState === "open") {
        void onDcOpen().catch(() =>
          teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: true })
        );
      }
    };

    pc.onicecandidate = (ev) => {
      if (peer.closed || peers.get(peer.nodeId) !== peer || !ev?.candidate) return;
      try {
        sendNodeSignal?.(peerNodeId, {
          type: "candidate",
          candidate:
            typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate,
        });
      } catch {}
    };

    pc.onconnectionstatechange = () => {
      if (peer.closed || peers.get(peer.nodeId) !== peer) return;
      const st = pc.connectionState;
      if (st === "failed" || st === "closed") {
        teardownPeer(peerNodeId, { expectedPeer: peer, scheduleReconnect: true });
      }
    };

    if (isInitiator) {
      const dc = pc.createDataChannel("phx-mesh", { ordered: true });
      attachDc(dc);
      void (async () => {
        try {
          const offer = await pc.createOffer();
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          await pc.setLocalDescription(offer);
          if (peer.closed || peers.get(peer.nodeId) !== peer) return;
          sendNodeSignal?.(peerNodeId, { type: "offer", sdp: offer.sdp });
        } catch (err) {
          log(`[cluster-mesh] Failed to create offer for ${peerNodeId} (${err?.message || err})`);
          teardownPeer(peerNodeId, { expectedPeer: peer, scheduleReconnect: true, disconnectBeam: false });
        }
      })();
    } else {
      pc.ondatachannel = (ev) => {
        if (ev?.channel) attachDc(ev.channel);
      };
    }

    return peer;
  }

  function applyVerifiedRevocationListInternal(revocationList) {
    if (!revocationList || typeof revocationList !== "object" || !revocationList.payload) {
      return false;
    }
    const check = verifyRevocationList(revocationList, {
      expectedClusterId: clusterId,
      expectedRootPubHash,
      currentEpoch: revocationListEpoch,
      requireStrictlyNewer: false,
    });
    if (!check.ok) {
      log(`[cluster-mesh] Rejected invalid revocation list (${check.error})`);
      return false;
    }
    revocationListEpoch = Math.max(revocationListEpoch, check.payload.epoch);
    for (const id of check.revokedSet) {
      revokedNodeIds.add(id);
      if (peers.has(id)) {
        log(`[cluster-mesh] Revoking active mesh link to ${id}`);
        teardownPeer(id, { scheduleReconnect: false, disconnectBeam: true });
      }
    }
    return true;
  }

  function start({
    clusterId: cid,
    nodeId,
    role = "web",
    nodeCert,
    nodeSecretKeyB64,
    rootPubHash,
    revocationList = null,
    iceServers: servers = [],
    deferBeamBootstrap: startDeferBeamBootstrap = undefined,
  }) {
    if (!cid || !CLUSTER_ID_RE.test(cid) || !nodeId || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid cluster mesh start parameters");
    }
    const normalizedRootHash = typeof rootPubHash === "string" ? rootPubHash.toLowerCase() : "";
    if (!SHA512_HEX_RE.test(normalizedRootHash)) {
      throw new Error("Cluster mesh requires a valid 128-hex expectedRootPubHash");
    }
    stop({ clearPrimary: false });
    meshGen += 1;
    startGen += 1;
    active = true;
    activeDeferBeamBootstrap =
      startDeferBeamBootstrap !== undefined
        ? Boolean(startDeferBeamBootstrap)
        : Boolean(deferBeamBootstrap);
    clusterId = cid;
    myNodeId = nodeId;
    myRole = role || "web";
    myCert = nodeCert;
    myNodeSecretKeyBytes = base64UrlToBytes(nodeSecretKeyB64);
    expectedRootPubHash = normalizedRootHash;
    revocationListEpoch = 0;
    revokedNodeIds = new Set();
    if (revocationList) {
      applyVerifiedRevocationListInternal(revocationList);
    }
    iceServers = Array.isArray(servers) ? servers.slice() : [];
    knownTopologyPeerIds = new Set();
    knownTopologyPeerRoles = new Map();
    clearSlotEnvFallbackTimer();
    slotEnvFallbackExpired = false;
    beamBootstrapped = false;
    localErlNode = "";
    if (myRole === "control") {
      initialSlotEnvSynced = true;
      const curCfg = getMySlotTargetConfig();
      localAppliedSlotEnv = {
        slot: localEffectiveSlot,
        epoch: curCfg.stagedEpoch || 0,
        pgProviderNodeId: curCfg.pgProviderNodeId || "",
        env: { ...(curCfg.env || {}) },
      };
    } else {
      initialSlotEnvSynced = false;
      localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };
    }
    emitMeshState();
    if (!activeDeferBeamBootstrap) {
      void ensureGuestBeamBootstrapped();
    }
  }

  function updateRevocations(revocationList) {
    if (!active || !clusterId || !expectedRootPubHash) return false;
    return applyVerifiedRevocationListInternal(revocationList);
  }

  function updateLocalCert(newCert) {
    if (!active || !clusterId || !myNodeId) return false;
    if (
      !newCert ||
      typeof newCert !== "object" ||
      !newCert.payload ||
      typeof newCert.sigB64 !== "string"
    ) {
      return false;
    }
    if (newCert.payload.clusterId !== clusterId || newCert.payload.nodeId !== myNodeId) {
      return false;
    }
    const curIssued = Number.isSafeInteger(myCert?.payload?.issuedAt) ? myCert.payload.issuedAt : 0;
    const nextIssued = Number.isSafeInteger(newCert.payload.issuedAt) ? newCert.payload.issuedAt : 0;
    if (nextIssued < curIssued) {
      return false;
    }
    myCert = newCert;
    log(`[cluster-mesh] Refreshed local node certificate (expires ${newCert.payload.expiresAt})`);
    return true;
  }

  function syncTopology(nodesList = [], nextIceServers = null) {
    if (!active || !myNodeId) return;
    if (Array.isArray(nextIceServers) && nextIceServers.length > 0) {
      iceServers = nextIceServers.slice();
    }
    const nextPeerIds = new Set();
    const nextPeerRoles = new Map();
    for (const n of nodesList || []) {
      if (!n || typeof n.nodeId !== "string" || !NODE_ID_RE.test(n.nodeId)) continue;
      if (n.nodeId === myNodeId) continue;
      if (revokedNodeIds.has(n.nodeId)) continue;
      nextPeerIds.add(n.nodeId);
      if (typeof n.role === "string" && VALID_MESH_ROLES.has(n.role)) {
        nextPeerRoles.set(n.nodeId, n.role);
      }
    }
    knownTopologyPeerIds = nextPeerIds;
    knownTopologyPeerRoles = nextPeerRoles;
    if (slotEnvFallbackTimer && !hasPendingControlSlotEnv()) {
      clearSlotEnvFallbackTimer();
      void reconcileRemotePgProvider();
    }

    // Tear down peers that departed topology
    for (const existingId of Array.from(peers.keys())) {
      if (!nextPeerIds.has(existingId)) {
        teardownPeer(existingId, { scheduleReconnect: false, disconnectBeam: true });
      }
    }

    // Initiate PQC mesh link toward peers with larger nodeId (deterministic glare-free)
    for (const pid of nextPeerIds) {
      if (myNodeId < pid && !peers.has(pid)) {
        startPeerConnection(pid, { isInitiator: true });
      }
    }
  }

  async function handleNodeSignal(fromNodeId, payload) {
    if (!active || !myNodeId || !payload || typeof payload !== "object") return;
    if (!NODE_ID_RE.test(fromNodeId) || fromNodeId === myNodeId) return;
    if (revokedNodeIds.has(fromNodeId)) return;

    const sigType = payload.type;
    if (sigType === "offer" && typeof payload.sdp === "string") {
      // Glare guard: only accept offers from strictly smaller nodeId
      if (!(fromNodeId < myNodeId)) return;

      const existing = peers.get(fromNodeId);
      if (existing) {
        // Protect live authenticated PQC DataChannel from forged replacement SDP DoS
        if (
          (existing.pqcState === "pqc_ready" || existing.pqcState === "beam_linked") &&
          existing.dc &&
          existing.dc.readyState === "open"
        ) {
          log(`[cluster-mesh] Ignored redundant offer for live authenticated peer ${fromNodeId}`);
          return;
        }
        teardownPeer(fromNodeId, {
          expectedPeer: existing,
          scheduleReconnect: false,
          disconnectBeam: false,
        });
      } else {
        if (peers.size >= MAX_MESH_PEERS) return;
        if (!knownTopologyPeerIds.has(fromNodeId) && countUnknownPendingPeers() >= MAX_UNKNOWN_PENDING_PEERS) {
          return;
        }
      }

      const peer = startPeerConnection(fromNodeId, { isInitiator: false });
      if (!peer) return;
      try {
        await peer.pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        peer.remoteDescSet = true;
        for (const c of peer.pendingCandidates) {
          await peer.pc.addIceCandidate(c).catch(() => {});
        }
        peer.pendingCandidates = [];
        const answer = await peer.pc.createAnswer();
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        await peer.pc.setLocalDescription(answer);
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        sendNodeSignal?.(fromNodeId, { type: "answer", sdp: answer.sdp });
      } catch (err) {
        log(`[cluster-mesh] Failed handling offer from ${fromNodeId} (${err?.message || err})`);
        teardownPeer(fromNodeId, {
          expectedPeer: peer,
          scheduleReconnect: false,
          disconnectBeam: false,
        });
      }
      return;
    }

    const peer = peers.get(fromNodeId);
    if (!peer || peer.closed) return;

    if (sigType === "answer" && typeof payload.sdp === "string") {
      if (!peer.isInitiator || peer.remoteDescSet) return;
      try {
        await peer.pc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
        if (peer.closed || peers.get(fromNodeId) !== peer) return;
        peer.remoteDescSet = true;
        for (const c of peer.pendingCandidates) {
          await peer.pc.addIceCandidate(c).catch(() => {});
        }
        peer.pendingCandidates = [];
      } catch (err) {
        log(`[cluster-mesh] Failed applying answer from ${fromNodeId} (${err?.message || err})`);
        teardownPeer(fromNodeId, { expectedPeer: peer, scheduleReconnect: true, disconnectBeam: false });
      }
      return;
    }

    if (sigType === "candidate" && payload.candidate) {
      if (peer.remoteDescSet) {
        await peer.pc.addIceCandidate(payload.candidate).catch(() => {});
      } else if (peer.pendingCandidates.length < 64) {
        peer.pendingCandidates.push(payload.candidate);
      }
    }
  }

  async function rebootstrapGuestBeam() {
    if (!active || !myNodeId) return;
    lightTidewave?.reset?.();
    beamBootstrapped = false;
    beamBootstrapPromise = null;
    void reconcileRemotePgProvider();
    if (Object.keys(localAppliedSlotEnv.env || {}).length > 0) {
      emitSlotEnvChange({ apply: true });
    }
    const hasActivePeers = Array.from(peers.values()).some(
      (peer) => !peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")
    );
    if (activeDeferBeamBootstrap && !hasActivePeers) {
      return;
    }
    const ok = await ensureGuestBeamBootstrapped();
    if (!ok) return;
    for (const peer of peers.values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        peer.localBeamReady = false;
        peer.beamConnectInFlight = false;
        peer.beamConnectAttempt = 0;
        peer.beamLinked = false;
        peer.pqcState = "pqc_ready";
        triggerPrepareBeamForPeer(peer);
      }
    }
  }

  function stop({ clearPrimary = true } = {}) {
    const wasBootstrapped = beamBootstrapped;
    const wasBootstrapTouched = beamBootstrapTouched;
    const prevBootstrap = beamBootstrapPromise;
    const prevShortName = myNodeId ? erlNodeShortName(myNodeId) : lastBootstrapShortName;
    meshGen += 1;
    const stopStartGen = startGen;
    active = false;
    knownTopologyPeerIds.clear();
    knownTopologyPeerRoles.clear();
    clearSlotEnvFallbackTimer();
    slotEnvFallbackExpired = false;
    const hadAppliedEnv = Object.keys(localAppliedSlotEnv.env || {}).length > 0;
    localPgProvider = null;
    slotEnvConfig = sanitizeSlotEnvConfig(null);
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    slotEnvSignSeq += 1;
    initialSlotEnvSynced = false;
    localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };
    const hadRemotePg = Boolean(activeRemotePg);
    const prevPgVm = closeRemotePgTunnelSync();
    activeRemotePg = null;
    if (prevPgVm) {
      void stopGuestVsockRelay(prevPgVm, PG_TUNNEL_LOCAL_PORT);
    }
    for (const pid of Array.from(peers.keys())) {
      teardownPeer(pid, { scheduleReconnect: false, disconnectBeam: true });
    }
    const prevPeerQueues = Array.from(peerBeamOpQueues.values());
    portToPeer.clear();
    if (myNodeSecretKeyBytes) {
      try { myNodeSecretKeyBytes.fill(0); } catch {}
      myNodeSecretKeyBytes = null;
    }
    clusterId = null;
    myNodeId = null;
    myCert = null;
    expectedRootPubHash = "";
    revocationListEpoch = 0;
    revokedNodeIds.clear();
    beamBootstrapped = false;
    beamBootstrapPromise = null;
    beamRetryAttempt = 0;
    if (beamRetryTimer) {
      clearTimeout(beamRetryTimer);
      beamRetryTimer = null;
    }
    localErlNode = "";
    if (clearPrimary && (wasBootstrapped || wasBootstrapTouched)) {
      beamBootstrapTouched = false;
      lastBootstrapShortName = "";
      const waitables = [...prevPeerQueues, ...(prevBootstrap ? [prevBootstrap] : [])];
      void Promise.allSettled(waitables).then(() => {
        if (stopStartGen !== startGen) return;
        return runElixir(
          `if Code.ensure_loaded?(PhxPage.ClusterMesh), do: PhxPage.ClusterMesh.leave_cluster("${prevShortName}")`
        ).catch(() => {});
      });
    }
    lightTidewave?.reset?.();
    if (hadRemotePg) {
      emitClusterPgChange(null);
    }
    if (hadAppliedEnv) {
      emitSlotEnvChange({ apply: true, env: {}, slot: "" });
    }
    emitMeshState();
  }

  return {
    start,
    stop,
    isActiveFor,
    syncTopology,
    updateRevocations,
    updateLocalCert,
    setLocalPgProvider,
    setSlotEnvConfig,
    restoreSlotEnvConfig,
    stageSlotEnv,
    applySlotEnv,
    setLocalEffectiveSlot,
    handleNodeSignal,
    rebootstrapGuestBeam,
    sendTagCodeFrame,
    broadcastTagCodeFrame,
    setTagCodeFrameHandler,
    setCodeSyncPeerHandlers,
    getCodeSyncPeers,
    getTagCodeLaneStats,
    getStatus: getMeshStatus,
  };
}
