// ============================================================================
// Hardcoded MCP Tool Schemas & Annotations (Never Reflected from Guest VM)
// ============================================================================
import { LOCAL_FILE_TOOLS } from "../ide/shared/local_tools.js";

const EXTRA_TOOL_SCHEMAS = Object.freeze([
  {
    name: "vm_get_health",
    description:
      "Read lightweight runtime pressure telemetry (VM RAM, Phoenix status, inflight MCP calls, main-thread event loop lag, tab visibility) to self-pace heavy operations.",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "editor_get_context",
    description:
      "Read the user's currently active editor file, cursor position, visible line range, selection, dirty status, and disk/buffer revisions. Restricted files are redacted. Unsaved selection text is returned as null with redacted=true unless the user explicitly enables Read Unsaved Buffers for this session.",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "editor_list_open_files",
    description:
      "List open workspace editor tabs (restricted files omitted) with active flag, dirty status, and buffer revision.",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "preview_get_selection",
    description:
      "Read elements currently picked by the user in Live Preview along with resolved Phoenix HEEx component name and source file/line.",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "vm_apply_patch",
    description:
      "Apply one or more exact-match incremental edits atomically to a single workspace file inside /workspace/app. Rejects missing or ambiguous matches, verifies optional expected_revision, triggers one Phoenix reload, and returns changed line ranges, new revision, and compile diagnostics.",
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
          description: "Optional disk revision token from vm_read_file or editor_get_context for conflict protection",
        },
        overwrite_dirty: {
          type: "boolean",
          description: "Set true only to overwrite a file with unsaved editor edits in this tab",
        },
      },
      required: ["path", "edits"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "vm_apply_changeset",
    description:
      "Validate and apply edits across multiple workspace files inside /workspace/app together, followed by a single Phoenix compile and hot-reload. Atomicity applies strictly to workspace files (never database migrations or SQL). Keeps files on compile error by default and returns structured diagnostics unless rollback_on_compile_error is true.",
    inputSchema: {
      type: "object",
      properties: {
        files: {
          type: "array",
          description: "List of workspace file entries (each with path and either edits or full content)",
          items: {
            type: "object",
            properties: {
              path: { type: "string", description: "Relative path inside /workspace/app" },
              edits: {
                type: "array",
                items: {
                  type: "object",
                  properties: {
                    old_text: { type: "string" },
                    new_text: { type: "string" },
                  },
                  required: ["old_text", "new_text"],
                },
              },
              content: { type: "string", description: "Full file replacement or new file content (mutually exclusive with edits)" },
              expected_revision: { type: "string", description: "Optional expected disk revision token" },
              overwrite_dirty: { type: "boolean" },
            },
            required: ["path"],
          },
        },
        rollback_on_compile_error: {
          type: "boolean",
          description: "When true, safely roll back written files if compilation fails and no later edits occurred (default false)",
        },
      },
      required: ["files"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "tidewave__get_logs",
    description: "Read recent Phoenix application logs from Tidewave MCP.",
    inputSchema: {
      type: "object",
      properties: { tail: { type: "integer", description: "Number of recent log lines (default 50, max 500)" } },
      required: [],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__get_source_location",
    description: "Resolve the file path and line number of an Elixir module or function.",
    inputSchema: {
      type: "object",
      properties: { reference: { type: "string", description: "Module or MFA string, e.g. Demo.Tasks" } },
      required: ["reference"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__get_docs",
    description: "Read Elixir documentation for a loaded module or function.",
    inputSchema: {
      type: "object",
      properties: { reference: { type: "string", description: "Module or MFA string" } },
      required: ["reference"],
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "tidewave__project_eval",
    description: "Evaluate Elixir code inside the guest Phoenix BEAM VM.",
    inputSchema: {
      type: "object",
      properties: { code: { type: "string", description: "Elixir expression to evaluate" } },
      required: ["code"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "tidewave__execute_sql_query",
    description: "Execute a SQL query against the active guest project Ecto Repo.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "SQL statement" },
        arguments: { type: "array", items: {}, description: "Optional bound query parameters" },
      },
      required: ["query"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "phoenix_restart",
    description: "Compile and cleanly restart the Phoenix server inside the guest VM.",
    inputSchema: {
      type: "object",
      properties: { need_compile: { type: "boolean", description: "Run mix compile before restart (default true)" } },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_get_status",
    description:
      "Inspect sanitized read-only cluster topology, active routing policy, and database HA status (never returns keys or credentials).",
    inputSchema: { type: "object", properties: {}, required: [] },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_switch_traffic",
    description:
      "Switch live cluster routing policy (Blue/Green pool switch, A/B weights, or single-node pin). Requires human confirmation in the browser tab by default.",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["blue-green", "ab-weighted", "manual-pin"] },
        active_variant: { type: "string", enum: ["blue", "green"], description: "For blue-green mode" },
        weights: {
          type: "object",
          properties: { blue: { type: "integer" }, green: { type: "integer" }, canary: { type: "integer" } },
          description: "For ab-weighted mode (integers summing to 100)",
        },
        node_id: { type: "string", description: "For manual-pin mode (16-char node ID)" },
        sticky: { type: "boolean", description: "Optional sticky routing toggle" },
      },
      required: ["mode"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_set_node_slot",
    description: "Reassign an online cluster web node to a pool slot (blue, green, or canary).",
    inputSchema: {
      type: "object",
      properties: {
        node_id: { type: "string" },
        slot: { type: "string", enum: ["blue", "green", "canary"] },
      },
      required: ["node_id", "slot"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_drain_local_node",
    description: "Enable or disable graceful visitor drain on this local browser tab node.",
    inputSchema: {
      type: "object",
      properties: { draining: { type: "boolean" } },
      required: ["draining"],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "cluster_create_node_invite",
    description:
      "Generate a single-use SAS-verified node invite displayed inside the browser tab UI (invite secret is never returned over MCP).",
    inputSchema: {
      type: "object",
      properties: {
        label: { type: "string", description: "Human label for the invited node, e.g. node-2" },
        slot: { type: "string", enum: ["blue", "green", "canary"], description: "Target pool slot (default green)" },
      },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "db_ha_move_primary",
    description:
      "Perform a zero-loss planned Replicated HA primary switchover to a healthy streaming replica node (must be called from the current Primary tab).",
    inputSchema: {
      type: "object",
      properties: { target_node_id: { type: "string", description: "16-char node ID of healthy replica" } },
      required: ["target_node_id"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "db_ha_set_durability",
    description: "Update Replicated HA durability and auto-failover settings.",
    inputSchema: {
      type: "object",
      properties: {
        sync_policy: { type: "string", enum: ["async", "sync"] },
        sync_degrade_policy: { type: "string", enum: ["manual_warn", "auto_degrade"] },
        auto_failover: { type: "boolean" },
      },
      required: [],
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
]);

function annotateLocalTool(t) {
  if (t.name === "vm_read_file") {
    return {
      ...t,
      description:
        "Read a workspace file inside /workspace/app (full or line slice) and return its disk_revision token for safe incremental patching.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string", description: "Relative path inside /workspace/app" },
          start_line: { type: "integer", description: "Optional 1-indexed first line to return" },
          end_line: { type: "integer", description: "Optional 1-indexed last line to return (inclusive)" },
        },
        required: ["path"],
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "vm_write_file") {
    return {
      ...t,
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
          expected_revision: {
            type: "string",
            description: "Optional disk revision token; full-file writes always reject stale revisions without merging",
          },
          overwrite_dirty: {
            type: "boolean",
            description: "Set true only to overwrite a file that has unsaved editor edits in this tab",
          },
        },
        required: ["path", "content"],
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "hexdocs_llms_txt") {
    return {
      ...t,
      description:
        "Fetch official ExDoc v0.40+ llms.txt or Markdown doc page from <package>.hexdocs.pm/llms.txt.",
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    };
  }
  if (t.name === "hex_search_packages") {
    return {
      ...t,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    };
  }
  if (t.name === "hex_list_deps") {
    return {
      ...t,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "hex_add_packages") {
    return {
      ...t,
      inputSchema: {
        ...t.inputSchema,
        properties: {
          ...t.inputSchema.properties,
          overwrite_dirty: {
            type: "boolean",
            description: "Set true only to overwrite unsaved editor edits in mix.exs",
          },
        },
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    };
  }
  if (t.name === "hex_remove_packages") {
    return {
      ...t,
      inputSchema: {
        ...t.inputSchema,
        properties: {
          ...t.inputSchema.properties,
          overwrite_dirty: {
            type: "boolean",
            description: "Set true only to overwrite unsaved editor edits in mix.exs",
          },
        },
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    };
  }
  if (t.name === "live_debugger_get_trace_detail") {
    return {
      ...t,
      description:
        "Fetch details of a single LiveDebugger trace by ID (socket.private is always omitted for security).",
      inputSchema: {
        type: "object",
        properties: {
          pid: { type: "string" },
          trace_id: { type: "integer", description: "Non-positive trace ID such as 0, -1, -42" },
        },
        required: ["pid", "trace_id"],
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    };
  }
  if (t.name === "cdp_eval") {
    return {
      ...t,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    };
  }
  return {
    ...t,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: t.name === "hexdocs_llms_txt",
    },
  };
}

export const ALL_MCP_TOOLS = Object.freeze([
  ...LOCAL_FILE_TOOLS.map(annotateLocalTool),
  ...EXTRA_TOOL_SCHEMAS,
]);
