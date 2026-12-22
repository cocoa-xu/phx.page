// ============================================================================
// BYOK Zero-Trust Browser AI Agent + Tidewave MCP Client
// ============================================================================
// Thin facade re-exporting 100% of live exports from modular implementations
// under ./__phx/ide/.

export {
  DEFAULT_ENDPOINTS,
  API_FORMATS,
  DEFAULT_FORMAT_BY_PROVIDER,
  isLoopbackHost,
  isOpenRouterTarget,
  getReasoningEffortOptions,
  normalizeReasoningEffort,
  getReasoningWireHint,
  validateEndpointUrl,
  resolveEndpointUrl,
} from "./__phx/ide/ai/provider_catalog.js";

export {
  BLOCKED_TIDEWAVE_TOOLS,
  isBlockedTidewaveTool,
  filterTidewaveTools,
  TidewaveMcpClient,
} from "./__phx/ide/shared/tidewave_mcp.js";

export { formatToolSummaryHint } from "./__phx/ide/ai/tool_hints.js";

export { runAgentTurn } from "./__phx/ide/ai/agent_step_loop.js";
