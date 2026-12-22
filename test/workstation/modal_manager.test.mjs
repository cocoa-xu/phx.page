import test from "node:test";
import assert from "node:assert/strict";
import { createModalManager, trapModalTabKey } from "../../public/__phx/ide/ui/modal_manager.js";

function makeFakeButton(id, docState) {
  return {
    id,
    disabled: false,
    isConnected: true,
    focus() {
      docState.activeElement = this;
    },
    getAttribute() {
      return null;
    },
    closest() {
      return null;
    },
  };
}

function makeFakeModal(id, buttons) {
  const classes = new Set(["hidden"]);
  return {
    id,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    },
    querySelectorAll: () => buttons,
    contains: (el) => buttons.includes(el),
  };
}

test("modal_manager traps Tab focus across all 12+ modals, restores focus, and sweeps VM-bound modals on teardown", () => {
  const docState = { activeElement: null };
  const triggerBtn = makeFakeButton("trigger", docState);
  docState.activeElement = triggerBtn;

  const mgr = createModalManager({ doc: docState });

  const modalDefs = [
    ["dbConfirm", true],
    ["dbReset", true],
    ["shortcuts", false],
    ["hexPicker", true],
    ["flyGraduate", true],
    ["clusterConsole", false],
    ["clusterJoin", false],
    ["p2pShare", false],
    ["aiSettings", false],
    ["mount", true],
    ["cdp", true],
    ["untrustedImport", true],
    ["import", true],
  ];

  const modals = new Map();
  const closeCalls = [];

  for (const [id, closeOnVmTeardown] of modalDefs) {
    const b1 = makeFakeButton(`${id}-first`, docState);
    const b2 = makeFakeButton(`${id}-last`, docState);
    const el = makeFakeModal(id, [b1, b2]);
    modals.set(id, { el, b1, b2 });
    mgr.registerModal(id, {
      el,
      closeOnVmTeardown,
      closeOnEscape: true,
      focusTrap: true,
      close: ({ restoreFocus = true } = {}) => {
        el.classList.add("hidden");
        closeCalls.push({ id, restoreFocus });
      },
    });
  }

  assert.equal(mgr.getRegisteredIds().length, 13);
  assert.equal(mgr.isAnyModalOpen(), false);

  // Open aiSettings (previously lacked focus trap in app.js!) and verify Tab wraps last -> first and Shift+Tab wraps first -> last
  const ai = modals.get("aiSettings");
  ai.el.classList.remove("hidden");
  mgr.noteOpened("aiSettings");
  ai.b2.focus();

  let prevented = false;
  const handledForward = mgr.handleKeydown({
    key: "Tab",
    shiftKey: false,
    preventDefault: () => {
      prevented = true;
    },
  });
  assert.equal(handledForward, true);
  assert.equal(prevented, true);
  assert.equal(docState.activeElement, ai.b1, "Tab from last focusable must wrap to first");

  prevented = false;
  const handledBack = mgr.handleKeydown({
    key: "Tab",
    shiftKey: true,
    preventDefault: () => {
      prevented = true;
    },
  });
  assert.equal(handledBack, true);
  assert.equal(prevented, true);
  assert.equal(docState.activeElement, ai.b2, "Shift+Tab from first focusable must wrap to last");

  // Escape closes topmost modal and restores focus to triggerBtn
  mgr.handleKeydown({ key: "Escape", preventDefault: () => {} });
  assert.equal(ai.el.classList.contains("hidden"), true);
  assert.equal(docState.activeElement, triggerBtn);

  // Open multiple VM-dependent modals + 1 non-VM modal -> teardown sweeps ALL VM-dependent modals
  for (const id of ["cdp", "mount", "hexPicker", "flyGraduate", "import", "dbConfirm", "dbReset", "shortcuts"]) {
    modals.get(id).el.classList.remove("hidden");
    mgr.noteOpened(id);
  }
  const swept = mgr.closeTransientModalsOnVmTeardown();
  for (const id of ["cdp", "mount", "hexPicker", "flyGraduate", "import", "dbConfirm", "dbReset"]) {
    assert.ok(swept.includes(id), `Expected VM teardown sweep to close ${id}`);
    assert.equal(modals.get(id).el.classList.contains("hidden"), true);
  }
  assert.equal(modals.get("shortcuts").el.classList.contains("hidden"), false, "Non-VM modal should remain open");

  // trapModalTabKey handles modal with 0 focusable elements safely
  const emptyModal = makeFakeModal("empty", []);
  let emptyPrevented = false;
  assert.equal(
    trapModalTabKey({ key: "Tab", preventDefault: () => { emptyPrevented = true; } }, emptyModal, docState),
    true
  );
  assert.equal(emptyPrevented, true);
});
