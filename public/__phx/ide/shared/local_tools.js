// ============================================================================
// Shared Local Workspace, LiveDebugger, HexDocs, and CDP Tool Definitions
// ============================================================================
// Single source of truth consumed by both the in-browser BYOK AI agent
// (agent_step_loop.js) and the Browser-Tab MCP host (mcp_tools.js).

export const LOCAL_FILE_TOOLS = Object.freeze([
  {
    name: "vm_list_files",
    description: "List editable Elixir/HEEx/config files in /workspace/app.",
    inputSchema: { type: "object", properties: {}, required: [] },
  },
  {
    name: "vm_read_file",
    description:
      "Read a file inside /workspace/app by relative path (e.g. lib/demo_web/live/home_live.ex).",
    inputSchema: {
      type: "object",
      properties: { path: { type: "string" } },
      required: ["path"],
    },
  },
  {
    name: "vm_write_file",
    description:
      "Write full updated contents to a file inside /workspace/app. Phoenix code_reloader recompiles automatically.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        content: { type: "string" },
      },
      required: ["path", "content"],
    },
  },
  {
    name: "live_debugger_list_views",
    description:
      "List active Phoenix LiveView processes tracked by LiveDebugger (PIDs, modules, socket IDs, trace counts).",
    inputSchema: { type: "object", properties: {}, required: [] },
  },
  {
    name: "live_debugger_get_state",
    description:
      "Inspect full untruncated assigns, temporary assigns, and component tree of a LiveView PID (or LiveComponent CID).",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string", description: "PID string like 0.512.0" },
        cid: { type: "integer", description: "Optional LiveComponent CID integer" },
      },
      required: ["pid"],
    },
  },
  {
    name: "live_debugger_get_traces",
    description:
      "List recent callback traces (handle_event, handle_info, mount, render) and diffs captured by LiveDebugger for a PID, with execution times in microseconds.",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string", description: "PID string like 0.512.0" },
        limit: { type: "integer", description: "Max traces to return (default 20)" },
      },
      required: ["pid"],
    },
  },
  {
    name: "live_debugger_get_trace_detail",
    description:
      "Fetch full untruncated details of a single LiveDebugger trace by ID, including args, return_value, pre/post assigns diff, exact clause file:line, and error stacktrace.",
    inputSchema: {
      type: "object",
      properties: {
        pid: { type: "string" },
        trace_id: { type: "integer", description: "Non-positive trace ID such as 0, -1, -42" },
        include_private: { type: "boolean", description: "Include socket.private (default false)" },
      },
      required: ["pid", "trace_id"],
    },
  },
  {
    name: "hexdocs_llms_txt",
    description:
      "Fetch official ExDoc v0.40+ llms.txt or Markdown doc page directly from hexdocs.pm/<package>/llms.txt.",
    inputSchema: {
      type: "object",
      properties: {
        package: {
          type: "string",
          description: "Hex package name, e.g. phoenix_live_view, ecto_sqlite3, ash, req_llm",
        },
        page: {
          type: "string",
          description: "Optional doc page path without .md (leave empty for llms.txt index)",
        },
      },
      required: ["package"],
    },
  },
  {
    name: "cdp_screenshot",
    description:
      "Capture a 100% pixel-exact PNG screenshot of the running Phoenix app via in-VM Headless Chromium CDP (requires Headless CDP enabled).",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL inside VM, default http://127.0.0.1:4000/" },
        width: { type: "integer", description: "Viewport width (default 1280)" },
        height: { type: "integer", description: "Viewport height (default 800)" },
        full_page: { type: "boolean", description: "Capture full scrollable page" },
      },
    },
  },
  {
    name: "cdp_eval",
    description:
      "Evaluate JavaScript inside in-VM Headless Chromium via CDP Runtime.evaluate (for DOM checks, styles, or browser assertions).",
    inputSchema: {
      type: "object",
      properties: { expression: { type: "string" } },
      required: ["expression"],
    },
  },
  {
    name: "cdp_perf_metrics",
    description:
      "Read real Chrome DevTools Protocol Performance.getMetrics (JSHeapUsedSize, LayoutCount, RecalcStyleCount, Nodes, etc.) from in-VM Headless Chromium.",
    inputSchema: { type: "object", properties: {} },
  },
]);
