// ============================================================================
// Zero-Fork LiveDebugger v1.0.3 <-> AI Bridge (over Tidewave project_eval)
//
// Queries LiveDebugger's live :public ETS tables directly inside the BEAM VM
// using Tidewave's `arguments` + `json: true` (zero truncation, zero fork,
// zero DOM scraping of collapsed `%{...}`!).
// ============================================================================

async function evalJson(tidewave, code, args = []) {
  const res = await tidewave.callTool("project_eval", {
    code,
    arguments: args,
    json: true,
  });

  // Tidewave MCP returns { content: [{ type: "text", text: "<json>" }] }
  const txt = res?.content?.[0]?.text ?? (typeof res === "string" ? res : JSON.stringify(res));
  let parsed;
  try {
    parsed = JSON.parse(txt);
  } catch {
    if (res && res.isError) {
      throw new Error(txt || "project_eval failed");
    }
    return txt;
  }
  if (parsed && typeof parsed === "object" && parsed.success === false) {
    const errDetail = parsed.error || parsed.stderr || parsed.result || "project_eval failed";
    throw new Error(typeof errDetail === "string" ? errDetail : JSON.stringify(errDetail));
  }
  if (res && res.isError) {
    throw new Error(txt || "project_eval failed");
  }
  return parsed && typeof parsed === "object" && "result" in parsed ? parsed.result : parsed;
}

const ELIXIR_LIST_VIEWS = `
lv_views =
  if Code.ensure_loaded?(LiveDebugger.API.LiveViewDiscovery) do
    LiveDebugger.API.LiveViewDiscovery.debugged_lv_processes()
    |> Enum.map(fn lv ->
      pid_str = lv.pid |> :erlang.pid_to_list() |> List.to_string() |> String.trim_leading("<") |> String.trim_trailing(">")
      trace_count =
        case :ets.lookup(:lvdbg_traces_processes, lv.pid) do
          [{_, ref}] -> :ets.info(ref, :size) || 0
          _ -> 0
        end
      %{
        pid: pid_str,
        module: inspect(lv.module),
        socket_id: lv.socket_id,
        alive: lv.alive?,
        trace_count: trace_count
      }
    end)
  else
    []
  end

if lv_views != [] do
  lv_views
else
  Phoenix.LiveView.Debug.list_liveviews()
  |> Enum.reject(fn lv -> String.starts_with?(inspect(Map.get(lv, :view)), "LiveDebugger.") end)
  |> Enum.map(fn lv ->
    pid_str = lv.pid |> :erlang.pid_to_list() |> List.to_string() |> String.trim_leading("<") |> String.trim_trailing(">")
    trace_count =
      case :ets.lookup(:lvdbg_traces_processes, lv.pid) do
        [{_, ref}] -> :ets.info(ref, :size) || 0
        _ -> 0
      end
    sid = Map.get(lv, :id) || Map.get(lv, :topic)
    %{pid: pid_str, module: inspect(Map.get(lv, :view)), socket_id: sid, alive: Process.alive?(lv.pid), trace_count: trace_count}
  end)
end
`;

const ELIXIR_GET_STATE = `
[pid_str, cid_raw] = arguments
pid = :erlang.list_to_pid(String.to_charlist("<" <> String.trim(pid_str, "<>") <> ">"))
node_id =
  case cid_raw do
    nil -> pid
    "" -> pid
    n when is_integer(n) -> %Phoenix.LiveComponent.CID{cid: n}
    s when is_binary(s) ->
      case Integer.parse(s) do
        {n, ""} -> %Phoenix.LiveComponent.CID{cid: n}
        _ -> pid
      end
  end

inspect_opts = [pretty: true, limit: 60, printable_limit: 4096, width: 100]

if Code.ensure_loaded?(LiveDebugger.App.Debugger.NodeState.Queries) do
  assigns_str =
    case LiveDebugger.App.Debugger.NodeState.Queries.fetch_node_assigns(pid, node_id) do
      {:ok, assigns} -> inspect(assigns, inspect_opts)
      other -> inspect(other, inspect_opts)
    end

  temp_str =
    case LiveDebugger.App.Debugger.NodeState.Queries.fetch_node_temporary_assigns(pid, node_id) do
      {:ok, tmp} -> inspect(tmp, inspect_opts)
      _ -> "{}"
    end

  tree_str =
    case LiveDebugger.App.Debugger.ComponentsTree.Queries.fetch_components_tree(pid) do
      {:ok, %{tree: tree}} -> inspect(tree, inspect_opts)
      _ -> nil
    end

  %{
    pid: pid_str,
    node_id: inspect(node_id),
    assigns: assigns_str,
    temporary_assigns: temp_str,
    components_tree: tree_str
  }
else
  {:ok, socket} = Phoenix.LiveView.Debug.socket(pid)
  %{
    pid: pid_str,
    node_id: inspect(pid),
    assigns: inspect(socket.assigns, inspect_opts),
    temporary_assigns: "{}",
    components_tree: nil
  }
end
`;

const ELIXIR_GET_ASSIGN_KEY = `
[pid_str, cid_raw, key_str] = arguments
pid = :erlang.list_to_pid(String.to_charlist("<" <> String.trim(pid_str, "<>") <> ">"))
node_id =
  case cid_raw do
    n when is_integer(n) -> %Phoenix.LiveComponent.CID{cid: n}
    s when is_binary(s) ->
      case Integer.parse(s) do
        {n, ""} -> %Phoenix.LiveComponent.CID{cid: n}
        _ -> pid
      end
    _ -> pid
  end

inspect_opts = [pretty: true, limit: 120, printable_limit: 8192, width: 100]
{:ok, assigns} = LiveDebugger.App.Debugger.NodeState.Queries.fetch_node_assigns(pid, node_id)
found =
  Enum.find(assigns, fn {k, _v} -> to_string(k) == key_str end)

case found do
  {k, v} -> %{pid: pid_str, node_id: inspect(node_id), key: inspect(k), value: inspect(v, inspect_opts)}
  nil -> %{pid: pid_str, node_id: inspect(node_id), key: key_str, error: "Assign key not found"}
end
`;

const ELIXIR_GET_TRACES = `
[pid_str, limit] = arguments
pid = :erlang.list_to_pid(String.to_charlist("<" <> String.trim(pid_str, "<>") <> ">"))
lim = if is_integer(limit) and limit > 0, do: min(limit, 50), else: 20

case :ets.lookup(:lvdbg_traces_processes, pid) do
  [{_, ref}] ->
    traces =
      case LiveDebugger.API.TracesStorage.get!(ref, limit: lim) do
        {list, _cont} when is_list(list) -> list
        list when is_list(list) -> list
        _ ->
          ref
          |> :ets.tab2list()
          |> Enum.map(fn
            {_k, v} -> v
            v -> v
          end)
          |> Enum.sort_by(fn t -> if is_map(t), do: Map.get(t, :id, 0), else: 0 end, :asc)
          |> Enum.take(lim)
      end
    Enum.map(traces, fn
      %LiveDebugger.Structs.Trace.FunctionTrace{} = t ->
        %{
          id: t.id,
          type: "function",
          module: inspect(t.module),
          callback: "#{t.function}/#{t.arity}",
          cid: if(t.cid, do: t.cid.cid, else: nil),
          execution_time_us: t.execution_time,
          timestamp: t.timestamp,
          has_error: not is_nil(t.error),
          args_preview: inspect(
            (t.args || [])
            |> Enum.with_index()
            |> Enum.map(fn
              {_val, 1} when t.function == :mount and t.arity == 3 -> "<Session omitted>"
              {%Phoenix.LiveView.Socket{view: v}, _} -> "<Socket #{inspect(v)}>"
              {other, _} -> other
            end),
            limit: 12,
            printable_limit: 160
          )
        }
      %LiveDebugger.Structs.Trace.DiffTrace{} = d ->
        %{
          id: d.id,
          type: "diff",
          size_bytes: d.size,
          timestamp: d.timestamp
        }
      other ->
        %{id: Map.get(other, :id), type: inspect(other.__struct__)}
    end)
  _ ->
    []
end
`;

const ELIXIR_GET_TRACE_DETAIL = `
[pid_str, trace_id, include_private] = arguments
pid = :erlang.list_to_pid(String.to_charlist("<" <> String.trim(pid_str, "<>") <> ">"))
inspect_opts = [pretty: true, limit: 60, printable_limit: 4096, width: 100]

strip_socket_rec = fn
  _self, val, depth when include_private or depth > 12 ->
    val
  _self, %Phoenix.LiveView.Socket{} = s, _depth ->
    %{
      __struct__: Phoenix.LiveView.Socket,
      id: s.id,
      view: s.view,
      assigns: s.assigns,
      endpoint: s.endpoint,
      router: s.router,
      root_pid: s.root_pid,
      transport_pid: s.transport_pid,
      private: "<omitted for brevity; pass include_private: true to inspect>"
    }
  self, list, depth when is_list(list) ->
    Enum.map(list, &self.(self, &1, depth + 1))
  self, tuple, depth when is_tuple(tuple) ->
    tuple |> Tuple.to_list() |> Enum.map(&self.(self, &1, depth + 1)) |> List.to_tuple()
  self, %_{} = struct_val, depth ->
    struct_val
    |> Map.from_struct()
    |> Map.new(fn {k, v} -> {k, self.(self, v, depth + 1)} end)
    |> Map.put(:__struct__, struct_val.__struct__)
  self, map, depth when is_map(map) ->
    Map.new(map, fn {k, v} -> {k, self.(self, v, depth + 1)} end)
  _self, other, _depth ->
    other
end
strip_socket = fn val -> strip_socket_rec.(strip_socket_rec, val, 0) end

extract_socket_assigns = fn
  %Phoenix.LiveView.Socket{assigns: a} -> {:ok, a}
  {_, %Phoenix.LiveView.Socket{assigns: a}} -> {:ok, a}
  {_, %Phoenix.LiveView.Socket{assigns: a}, _} -> {:ok, a}
  _ -> :none
end

case :ets.lookup(:lvdbg_traces_processes, pid) do
  [{_, ref}] ->
    case LiveDebugger.API.TracesStorage.get_by_id!(ref, trace_id) do
      nil ->
        %{error: "Trace #{trace_id} not found for #{pid_str}"}

      %LiveDebugger.Structs.Trace.FunctionTrace{} = t ->
        source =
          try do
            case LiveDebugger.Utils.FunctionMatcher.find_matching_clause_line(t.module, t.function, t.args) do
              {:ok, loc} -> %{file: loc.source_file, line: loc.line}
              _ -> nil
            end
          rescue
            _ -> nil
          end

        pre_assigns =
          Enum.find_value(t.args || [], fn
            %Phoenix.LiveView.Socket{assigns: a} -> a
            _ -> nil
          end)

        post_assigns =
          case extract_socket_assigns.(t.return_value) do
            {:ok, a} -> a
            _ -> nil
          end

        assigns_diff =
          if is_map(pre_assigns) and is_map(post_assigns) do
            changed_keys =
              (Map.keys(pre_assigns) ++ Map.keys(post_assigns))
              |> Enum.uniq()
              |> Enum.reject(&(&1 == :__changed__))
              |> Enum.filter(fn k -> Map.get(pre_assigns, k) != Map.get(post_assigns, k) end)
              |> Enum.map(fn k ->
                %{
                  key: inspect(k),
                  before: inspect(Map.get(pre_assigns, k), inspect_opts),
                  after: inspect(Map.get(post_assigns, k), inspect_opts)
                }
              end)
            changed_keys
          else
            nil
          end

        return_preview =
          case t.return_value do
            %Phoenix.LiveView.Rendered{} -> "<Phoenix.LiveView.Rendered (HEEx template output)>"
            {tag, %Phoenix.LiveView.Socket{} = s} -> inspect({tag, strip_socket.(s)}, inspect_opts)
            {tag, %Phoenix.LiveView.Socket{} = s, opts} -> inspect({tag, strip_socket.(s), opts}, inspect_opts)
            other -> inspect(strip_socket.(other), inspect_opts)
          end

        %{
          id: t.id,
          type: "function",
          pid: pid_str,
          module: inspect(t.module),
          callback: "#{t.function}/#{t.arity}",
          cid: if(t.cid, do: t.cid.cid, else: nil),
          execution_time_us: t.execution_time,
          timestamp: t.timestamp,
          source: source,
          args:
            (t.args || [])
            |> Enum.with_index()
            |> Enum.map(fn
              {_a, 1} when not include_private and t.function == :mount and t.arity == 3 ->
                inspect("<Session omitted>", inspect_opts)
              {a, _} ->
                inspect(strip_socket.(a), inspect_opts)
            end),
          return_value: return_preview,
          assigns_diff: assigns_diff,
          error: if(t.error, do: inspect(strip_socket.(t.error), inspect_opts), else: nil)
        }

      %LiveDebugger.Structs.Trace.DiffTrace{} = d ->
        %{
          id: d.id,
          type: "diff",
          pid: pid_str,
          size_bytes: d.size,
          timestamp: d.timestamp,
          body: inspect(d.body, inspect_opts)
        }
    end
  _ ->
    %{error: "No trace table for PID #{pid_str}"}
end
`;

export function createLiveDebuggerBridge(tidewave) {
  return {
    listViews: () => evalJson(tidewave, ELIXIR_LIST_VIEWS, []),
    getState: (pid, cid = null) => evalJson(tidewave, ELIXIR_GET_STATE, [String(pid), cid]),
    getAssignKey: (pid, cid, key) => evalJson(tidewave, ELIXIR_GET_ASSIGN_KEY, [String(pid), cid, String(key)]),
    getTraces: (pid, limit = 20) => evalJson(tidewave, ELIXIR_GET_TRACES, [String(pid), Number(limit) || 20]),
    getTraceDetail: (pid, traceId, includePrivate = false) => {
      const allowPrivate =
        includePrivate === true ||
        Boolean(includePrivate && typeof includePrivate === "object" && includePrivate.includePrivate === true);
      return evalJson(tidewave, ELIXIR_GET_TRACE_DETAIL, [String(pid), Number(traceId), allowPrivate]);
    },
  };
}
