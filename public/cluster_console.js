// ============================================================================
// phx.page Cluster Console & Joiner UI (Zero DOM XSS Sinks)
// ============================================================================
// Thin facade re-exporting the orthogonal Cluster Console modules under
// ./__phx/cluster/ (Nodes, Traffic, Keys tabs, Add Node / SAS / Offline CSR,
// and Joiner dialog).

export { getNodeTrafficStatus } from "./__phx/cluster/ui_helpers.js";
export { createClusterConsole } from "./__phx/cluster/console_shell.js";
export { createClusterJoinDialog } from "./__phx/cluster/join_dialog.js";
