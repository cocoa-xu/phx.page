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
    name: "vm_search_files",
    description:
      "Search text or regex matches across allowed workspace files inside /workspace/app (automatically excludes secrets, .env*, _build, deps, .git, and node_modules).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Literal text or ERE regex pattern to search for (max 200 chars)" },
        is_regex: { type: "boolean", description: "Treat query as a POSIX extended regular expression (default false)" },
        case_sensitive: { type: "boolean", description: "Match case-sensitively (default false)" },
        path: { type: "string", description: "Optional jailed subdirectory or file inside /workspace/app" },
        glob: { type: "string", description: "Optional filename or path glob filter such as *.ex or *.heex" },
        max_results: { type: "integer", description: "Maximum matching lines to return (default 50, max 100)" },
      },
      required: ["query"],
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
    name: "vm_apply_patch",
    description:
      "Apply one or more exact-match incremental edits atomically to a single workspace file inside /workspace/app. Rejects missing or ambiguous matches, verifies optional expected_revision, and triggers Phoenix reload.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Relative path inside /workspace/app" },
        edits: {
          type: "array",
          description: "Non-overlapping exact-match replacements matched simultaneously against the original file content",
          items: {
            type: "object",
            properties: {
              old_text: { type: "string", description: "Exact unique text to replace" },
              new_text: { type: "string", description: "Replacement text" },
            },
            required: ["old_text", "new_text"],
          },
        },
        expected_revision: {
          type: "string",
          description: "Optional disk revision token for optimistic conflict protection",
        },
      },
      required: ["path", "edits"],
    },
  },
  {
    name: "mix_task",
    description:
      "Run an allowlisted Mix task inside /workspace/app (test, format, compile, ecto.migrate, ecto.rollback, ecto.reset, phx.routes, deps.tree) with strictly validated safe flags and relative paths. Spawns a fresh Mix BEAM process (~2 to 4 s), so prefer project_eval for quick in-BEAM Elixir queries and use mix_task for ExUnit tests, formatter checks, Ecto migrations, routes, or dep trees.",
    inputSchema: {
      type: "object",
      properties: {
        task: {
          type: "string",
          enum: [
            "test",
            "format",
            "compile",
            "ecto.migrate",
            "ecto.rollback",
            "ecto.reset",
            "phx.routes",
            "deps.tree",
          ],
          description: "Allowlisted Mix task name",
        },
        args: {
          type: "array",
          description: "Optional list of up to 10 validated safe flags or relative workspace paths",
          items: { type: "string" },
        },
      },
      required: ["task"],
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
    name: "hex_search_packages",
    description:
      "Search Hex.pm for Elixir/Erlang packages, returning latest version, ~> requirement, download count, docs URL, native NIF warning, and whether already in mix.exs.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Search query, e.g. ash, oban, timex" },
        limit: { type: "integer", description: "Max results to return (1 to 20, default 10)" },
      },
      required: ["query"],
    },
  },
  {
    name: "hex_list_deps",
    description: "List all Elixir/Hex dependencies currently declared in mix.exs.",
    inputSchema: { type: "object", properties: {}, required: [] },
  },
  {
    name: "hex_add_packages",
    description:
      "Safely add one or more Hex packages to mix.exs and run a single mix deps.get, compile, and Phoenix restart. Omit version to auto-resolve the latest stable release from hex.pm. Batch multiple packages in one call to avoid redundant compiles.",
    inputSchema: {
      type: "object",
      properties: {
        packages: {
          type: "array",
          description: "List of Hex packages to add (batch multiple packages in one call)",
          items: {
            type: "object",
            properties: {
              name: { type: "string", description: "Hex package name, e.g. ash, ash_sqlite" },
              version: {
                type: "string",
                description: "Optional Hex version requirement, e.g. ~> 3.0 (auto-resolved from hex.pm if omitted)",
              },
            },
            required: ["name"],
          },
        },
        install: {
          type: "boolean",
          description: "Run mix deps.get, compile, and restart Phoenix immediately after updating mix.exs (default true)",
        },
      },
      required: ["packages"],
    },
  },
  {
    name: "hex_remove_packages",
    description:
      "Safely remove one or more Hex packages from mix.exs, unlock and clean unused dependencies, recompile, and restart Phoenix.",
    inputSchema: {
      type: "object",
      properties: {
        packages: {
          type: "array",
          description: "List of Hex package names to remove, e.g. [\"req_llm\"]",
          items: { type: "string" },
        },
        clean_and_restart: {
          type: "boolean",
          description: "Unlock/clean unused deps, compile, and restart Phoenix after updating mix.exs (default true)",
        },
        force: {
          type: "boolean",
          description: "Allow removing protected core packages (phoenix, bandit); default false",
        },
      },
      required: ["packages"],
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
