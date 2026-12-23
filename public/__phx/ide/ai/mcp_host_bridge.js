// ============================================================================
// Thin Staging-Only Topbar Button & Lazy Loader Bridge for Browser-Tab MCP
// ============================================================================
// Keeps the MCP button hidden and zero-cost whenever runtimeEnv.MCP_RELAY_URL
// is absent (Production stays 100% untouched until Staging verification passes).

export function createMcpHostBridge(ctx) {
  const btn = ctx.$("btn-mcp-host");
  const dot = ctx.$("mcp-btn-dot");
  const modal = ctx.$("mcp-host-modal");
  const root = ctx.$("mcp-host-root");
  const relayUrl = ctx.stores?.runtimeEnv?.MCP_RELAY_URL || "";

  if (!btn || !modal || !root || !relayUrl) return;
  btn.classList.remove("hidden");

  function isOpen() {
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function closeModal() {
    ctx.state.mcpHostInstance?.close?.();
    modal.classList.add("hidden");
    ctx.stores.modalManager?.noteClosed?.("mcp", { restoreFocus: true });
  }

  let openPromise = null;

  async function openModal() {
    if (!openPromise) {
      openPromise = ctx.modules
        .getMcpHost()
        .then((mod) => {
          if (!ctx.state.mcpHostInstance) {
            ctx.state.mcpHostInstance = mod.createBrowserMcpHost({
              ctx,
              modalEl: modal,
              rootEl: root,
              topbarBtnEl: btn,
              topbarDotEl: dot,
              onClose: closeModal,
            });
          }
          return ctx.state.mcpHostInstance;
        })
        .finally(() => {
          openPromise = null;
        });
    }
    const host = await openPromise;
    host.open();
    ctx.stores.modalManager?.noteOpened?.("mcp", { triggerEl: btn });
  }

  btn.addEventListener("click", () => {
    if (isOpen()) closeModal();
    else void openModal().catch((err) => ctx.actions.logVm?.(`[mcp] ${err?.message || err}`));
  });

  modal.addEventListener("click", (ev) => {
    if (ev.target === modal) closeModal();
  });

  ctx.stores.modalManager?.registerModal?.("mcp", {
    el: modal,
    isOpen,
    close: closeModal,
    closeOnVmTeardown: false,
  });

  ctx.register({ openMcpHostModal: openModal, closeMcpHostModal: closeModal });
}
