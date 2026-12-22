// Thin top-level facade for the phx.page Environment Panel.
// Preserves 100% export parity while keeping IDE submodules free of top-level DOM I/O.

import { createDropdown, closeAllDropdowns } from "./ui_dropdown.js";
import { createEnvPanel as createEnvPanelImpl } from "./__phx/ide/ui/env_panel_shell.js";

export {
  RESERVED_RUNTIME_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT,
  RESERVED_ENV_KEYS,
  isReservedRuntimeEnvKey,
  maskDatabaseUrl,
  maskEnvValue,
} from "./__phx/ide/ui/env_panel_parse.js";

export function createEnvPanel(opts = {}) {
  return createEnvPanelImpl({
    createDropdown,
    closeAllDropdowns,
    ...opts,
  });
}
