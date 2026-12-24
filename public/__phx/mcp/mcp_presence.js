// ============================================================================
// Orthogonal Agent Presence Event Bus, Session Identity Registry & View Bridge
// ============================================================================
// Driven automatically by MCP tool execution with zero client adaptation and
// zero latency added to tool calls. Feeds CM6 virtual cursors, reading/writing
// highlights, file tab & explorer activity badges, and opt-in Follow Agent.

import { REMOTE_CURSOR_PALETTE } from "../ide/editor/cm6_cursor_overlay.js";
import { panelIdToRelPath } from "../ide/editor/editor_helpers.js";
import { assertJailedMcpWorkspacePath, stripBidiAndControl } from "./mcp_policy.js";

const MAX_AGENT_SESSIONS = 32;
const MAX_ACTIVE_ENTRIES = 128;
const INFLIGHT_WATCHDOG_MS = 25_000;
const LINGER_MS = Object.freeze({
  reading: 3000,
  writing: 3600,
  inspecting: 2200,
});

export function buildStartedPresenceList(toolName, rawArgs) {
  const a = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
  const trySafe = (raw) => {
    try { return assertJailedMcpWorkspacePath(raw); } catch { return null; }
  };
  if (toolName === "vm_read_file") {
    const p = trySafe(a.path);
    if (!p) return [];
    const hasStart = Number.isInteger(a.start_line) && a.start_line >= 1;
    const hasEnd = Number.isInteger(a.end_line) && a.end_line >= 1;
    const isRanged = hasStart || hasEnd;
    const fromLine = hasStart ? a.start_line : 1;
    const toLine = hasEnd ? Math.max(fromLine, a.end_line) : fromLine;
    return [{
      action: "reading",
      path: p,
      ranges: isRanged ? [{ fromLine, toLine, kind: "reading" }] : [],
      caretLine: isRanged ? fromLine : null,
      fileLevelOnly: !isRanged,
    }];
  }
  if (toolName === "vm_write_file" || toolName === "vm_apply_patch") {
    const p = trySafe(a.path);
    return p ? [{ action: "writing", path: p, ranges: [], caretLine: null, fileLevelOnly: true }] : [];
  }
  if (toolName === "vm_apply_changeset" && Array.isArray(a.files)) {
    const out = [];
    for (const f of a.files.slice(0, 32)) {
      const p = trySafe(f?.path);
      if (p) out.push({ action: "writing", path: p, ranges: [], caretLine: null, fileLevelOnly: true });
    }
    return out;
  }
  return [];
}

function sanitizeAgentName(rawName, fallback = "MCP Agent") {
  if (typeof rawName !== "string") return fallback;
  const clean = stripBidiAndControl(rawName, 24).replace(/\s+/g, " ").trim();
  return clean || fallback;
}

function normalizeRanges(rawRanges) {
  if (!Array.isArray(rawRanges)) return [];
  const out = [];
  for (const r of rawRanges) {
    if (!r || typeof r !== "object") continue;
    const fromLine = Number.isFinite(r.fromLine) ? Math.max(1, Math.trunc(r.fromLine)) : null;
    if (!fromLine) continue;
    const toLine = Number.isFinite(r.toLine) ? Math.max(fromLine, Math.trunc(r.toLine)) : fromLine;
    const kind = r.kind === "reading" || r.kind === "added" || r.kind === "modified" || r.kind === "deleted"
      ? r.kind
      : "modified";
    out.push({ fromLine, toLine, kind });
  }
  return out;
}

export function createAgentPresenceBus({ now = () => Date.now() } = {}) {
  const sessions = new Map();
  const activeByKey = new Map();
  const listeners = new Set();
  const dirtyPaths = new Set();
  let nextColorSlot = 0;

  function pickColorIndex() {
    const used = new Set();
    for (const s of sessions.values()) used.add(s.colorIndex);
    for (let i = 0; i < REMOTE_CURSOR_PALETTE.length; i += 1) {
      const candidate = (nextColorSlot + i) % REMOTE_CURSOR_PALETTE.length;
      if (!used.has(candidate)) {
        nextColorSlot = (candidate + 1) % REMOTE_CURSOR_PALETTE.length;
        return candidate;
      }
    }
    const chosen = nextColorSlot % REMOTE_CURSOR_PALETTE.length;
    nextColorSlot = (nextColorSlot + 1) % REMOTE_CURSOR_PALETTE.length;
    return chosen;
  }

  function evictOldestSessionIfFull() {
    if (sessions.size < MAX_AGENT_SESSIONS) return;
    let oldestId = null;
    let oldestTs = Infinity;
    for (const [id, s] of sessions.entries()) {
      if (s.lastSeenAt < oldestTs) {
        oldestTs = s.lastSeenAt;
        oldestId = id;
      }
    }
    if (oldestId) removeSession(oldestId);
  }

  function registerSession(rawSessionId, clientInfo = null) {
    const agentId = String(rawSessionId || "").trim() || "default";
    const existing = sessions.get(agentId);
    const parsedName = clientInfo && typeof clientInfo === "object"
      ? sanitizeAgentName(clientInfo.name, existing?.agentName || "MCP Agent")
      : (existing?.agentName || "MCP Agent");
    if (existing) {
      existing.agentName = parsedName;
      existing.lastSeenAt = now();
      emitSnapshot(null);
      return { ...existing };
    }
    evictOldestSessionIfFull();
    const meta = {
      agentId,
      agentName: parsedName,
      colorIndex: pickColorIndex(),
      lastSeenAt: now(),
    };
    sessions.set(agentId, meta);
    emitSnapshot(null);
    return { ...meta };
  }

  function getAgentMeta(rawSessionId) {
    const agentId = String(rawSessionId || "").trim() || "default";
    const existing = sessions.get(agentId);
    if (existing) {
      existing.lastSeenAt = now();
      return { ...existing };
    }
    return registerSession(agentId, null);
  }

  function clearEntryTimer(rec) {
    if (rec?.timer) {
      clearTimeout(rec.timer);
      rec.timer = null;
    }
  }

  function removeEntryByKey(key) {
    const rec = activeByKey.get(key);
    if (!rec) return false;
    clearEntryTimer(rec);
    activeByKey.delete(key);
    dirtyPaths.add(rec.path);
    return true;
  }

  function buildSnapshot(lastEvent = null, { drainDirty = false } = {}) {
    const byPath = new Map();
    for (const rec of activeByKey.values()) {
      if (!byPath.has(rec.path)) byPath.set(rec.path, []);
      byPath.get(rec.path).push({
        agentId: rec.agentId,
        agentName: rec.agentName,
        colorIndex: rec.colorIndex,
        action: rec.action,
        phase: rec.phase,
        path: rec.path,
        ranges: rec.ranges,
        caretLine: rec.caretLine,
        caretCol: rec.caretCol,
        fileLevelOnly: rec.fileLevelOnly,
        revision: rec.revision || null,
        timestamp: rec.timestamp,
      });
    }
    const touchedPaths = Array.from(dirtyPaths);
    if (drainDirty) dirtyPaths.clear();
    return {
      agents: Array.from(sessions.values()).map((s) => ({ ...s })),
      byPath,
      touchedPaths,
      lastEvent,
    };
  }

  function emitSnapshot(lastEvent) {
    const snap = buildSnapshot(lastEvent, { drainDirty: true });
    for (const fn of listeners) {
      try { fn(snap); } catch {}
    }
  }

  function upsertActivityRecord(event) {
    if (!event || typeof event !== "object") return null;
    const meta = getAgentMeta(event.agentId);
    const path = typeof event.path === "string" ? event.path.trim() : "";
    if (!path) return null;
    const action = event.action === "reading" || event.action === "writing" ? event.action : "inspecting";
    const phase = event.phase === "completed" || event.phase === "failed" ? event.phase : "started";
    const key = `${meta.agentId}\0${path}`;
    const prev = activeByKey.get(key);

    if (phase === "failed") {
      if (prev && (!event.requestId || prev.requestId === event.requestId)) {
        removeEntryByKey(key);
        return { ...event, agentId: meta.agentId, agentName: meta.agentName, colorIndex: meta.colorIndex, path, action, phase };
      }
      return null;
    }

    clearEntryTimer(prev);
    let ranges = normalizeRanges(event.ranges);
    let fileLevelOnly = Boolean(event.fileLevelOnly) && ranges.length === 0;
    let caretLine = fileLevelOnly
      ? null
      : Number.isInteger(event.caretLine) && event.caretLine >= 1
        ? event.caretLine
        : ranges.length > 0
          ? ranges[0].fromLine
          : null;

    // Keep prior lingering writing diff visible while a back-to-back write on the same file is in flight
    if (phase === "started" && action === "writing" && ranges.length === 0 && prev?.action === "writing" && prev.ranges.length > 0) {
      ranges = prev.ranges;
      caretLine = prev.caretLine;
      fileLevelOnly = false;
    }

    const caretCol = Number.isInteger(event.caretCol) && event.caretCol >= 1 ? event.caretCol : null;
    const rec = {
      agentId: meta.agentId,
      agentName: meta.agentName,
      colorIndex: meta.colorIndex,
      requestId: event.requestId || "",
      action,
      phase,
      path,
      ranges,
      caretLine,
      caretCol,
      fileLevelOnly,
      revision: event.revision || null,
      timestamp: event.timestamp || now(),
      timer: null,
    };

    const ttlMs = phase === "started" ? INFLIGHT_WATCHDOG_MS : (LINGER_MS[action] || 3000);
    rec.timer = setTimeout(() => {
      if (activeByKey.get(key) === rec) {
        activeByKey.delete(key);
        dirtyPaths.add(path);
        emitSnapshot(null);
      }
    }, ttlMs);
    rec.timer.unref?.();

    if (!activeByKey.has(key) && activeByKey.size >= MAX_ACTIVE_ENTRIES) {
      const oldestKey = activeByKey.keys().next().value;
      if (oldestKey) removeEntryByKey(oldestKey);
    }
    activeByKey.set(key, rec);
    dirtyPaths.add(path);
    return {
      agentId: rec.agentId,
      agentName: rec.agentName,
      colorIndex: rec.colorIndex,
      requestId: rec.requestId,
      action: rec.action,
      phase: rec.phase,
      path: rec.path,
      ranges: rec.ranges,
      caretLine: rec.caretLine,
      fileLevelOnly: rec.fileLevelOnly,
      revision: rec.revision,
      timestamp: rec.timestamp,
    };
  }

  function applyActivity(event) {
    const out = upsertActivityRecord(event);
    if (out) emitSnapshot(out);
  }

  function applyBatchCompleted(baseEvent, items) {
    if (!Array.isArray(items) || items.length === 0) return;
    let primary = null;
    for (const item of items) {
      const out = upsertActivityRecord({
        ...baseEvent,
        phase: "completed",
        path: item.path,
        ranges: item.ranges,
        caretLine: item.caretLine,
        fileLevelOnly: item.fileLevelOnly,
        revision: item.revision,
      });
      if (!primary && out) primary = out;
    }
    if (primary) emitSnapshot(primary);
  }

  function removeSession(rawSessionId) {
    const agentId = String(rawSessionId || "").trim();
    if (!agentId) return;
    sessions.delete(agentId);
    for (const [key, rec] of Array.from(activeByKey.entries())) {
      if (rec.agentId === agentId) removeEntryByKey(key);
    }
    emitSnapshot(null);
  }

  function clearAll() {
    for (const key of Array.from(activeByKey.keys())) removeEntryByKey(key);
    sessions.clear();
    emitSnapshot(null);
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return {
    registerSession,
    getAgentMeta,
    emitEvent: applyActivity,
    emitBatchCompleted: applyBatchCompleted,
    removeSession,
    clearAll,
    subscribe,
    getSnapshot: () => buildSnapshot(null, { drainDirty: false }),
  };
}

function getPaletteColor(colorIndex) {
  const len = REMOTE_CURSOR_PALETTE.length;
  const idx = ((Math.trunc(Number(colorIndex) || 0) % len) + len) % len;
  return REMOTE_CURSOR_PALETTE[idx]?.color || "#38bdf8";
}

export function createAgentPresenceViewBridge({ ctx, bus }) {
  const doc = ctx.doc || (typeof document !== "undefined" ? document : null);
  let followEnabled = false;
  let followPaused = false;
  let followAgentId = null;
  let followSeq = 0;
  let destroyed = false;

  let pillWrap = null;
  let pillBtn = null;
  let pillDot = null;
  let pillLabel = null;
  let boundDockRoot = null;

  function findDockRoot() {
    return ctx.$?.("dock-root") || doc?.getElementById?.("dock-root") || doc?.querySelector?.(".dock-root") || null;
  }

  function bindDockRootListeners(rootEl) {
    if (!rootEl || boundDockRoot === rootEl) return;
    if (boundDockRoot) {
      boundDockRoot.removeEventListener("wheel", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("pointerdown", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("keydown", onUserEditorInteraction, true);
    }
    boundDockRoot = rootEl;
    boundDockRoot.addEventListener("wheel", onUserEditorInteraction, { passive: true, capture: true });
    boundDockRoot.addEventListener("pointerdown", onUserEditorInteraction, { passive: true, capture: true });
    boundDockRoot.addEventListener("keydown", onUserEditorInteraction, { passive: true, capture: true });
  }

  function mountFollowPill() {
    if (!doc) return;
    const dockRoot = findDockRoot();
    if (!dockRoot) return;
    bindDockRootListeners(dockRoot);

    if (!pillWrap) {
      pillWrap = doc.createElement("div");
      pillWrap.className = "mcp-follow-pill hidden";
      pillWrap.setAttribute("role", "region");
      pillWrap.setAttribute("aria-label", "MCP agent follow control");

      pillBtn = doc.createElement("button");
      pillBtn.type = "button";
      pillBtn.className = "mcp-follow-btn";

      pillDot = doc.createElement("span");
      pillDot.className = "mcp-follow-dot";
      pillDot.setAttribute("aria-hidden", "true");

      pillLabel = doc.createElement("span");
      pillLabel.className = "mcp-follow-label";
      pillLabel.textContent = "Follow Agent";

      pillBtn.append(pillDot, pillLabel);
      pillBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (followEnabled && followPaused) followPaused = false;
        else { followEnabled = !followEnabled; followPaused = false; }
        renderFollowPill(bus.getSnapshot());
      });
      pillWrap.appendChild(pillBtn);
    }

    // Prefer top-right of the active code editor leaf header so no code or preview is ever covered
    const fileActions = dockRoot.querySelector?.('.dock-leaf[data-active-kind="file"] > .dock-leaf-header > .dock-leaf-actions') || null;
    if (fileActions) {
      pillWrap.classList.remove("is-floating");
      if (pillWrap.parentNode !== fileActions) {
        const maxBtn = fileActions.querySelector(".dock-leaf-max-btn");
        if (maxBtn && maxBtn.parentNode === fileActions) fileActions.insertBefore(pillWrap, maxBtn);
        else fileActions.appendChild(pillWrap);
      }
    } else {
      pillWrap.classList.add("is-floating");
      if (!pillWrap.isConnected || pillWrap.parentNode !== dockRoot) {
        dockRoot.appendChild(pillWrap);
      }
    }
  }

  function onUserEditorInteraction(ev) {
    if (!followEnabled || followPaused) return;
    const target = ev?.target;
    if (pillWrap && target && pillWrap.contains(target)) return;
    // Pause Follow only on real editor interaction (never when scrolling Preview, Logs, or DB)
    if (target && typeof target.closest === "function" && !target.closest('.cm-dock-pane, .dock-tab[data-panel-id^="file:"]')) {
      return;
    }
    followPaused = true;
    renderFollowPill(bus.getSnapshot());
  }

  function renderFollowPill(snap) {
    mountFollowPill();
    if (!pillWrap || !pillBtn || !pillDot || !pillLabel) return;
    const agents = Array.isArray(snap?.agents) ? snap.agents : [];
    if (agents.length === 0) {
      pillWrap.classList.add("hidden");
      followEnabled = false;
      followPaused = false;
      followAgentId = null;
      return;
    }
    let target = agents.find((a) => a.agentId === followAgentId) || null;
    if (!target) {
      target = agents[agents.length - 1];
      followAgentId = target.agentId;
    }
    pillWrap.classList.remove("hidden");
    pillDot.style.backgroundColor = getPaletteColor(target.colorIndex);
    pillBtn.classList.toggle("is-following", followEnabled && !followPaused);
    pillBtn.classList.toggle("is-paused", followEnabled && followPaused);
    if (!followEnabled) {
      pillLabel.textContent = `Follow ${target.agentName}`;
      pillBtn.title = `Follow ${target.agentName} as it reads and edits files`;
    } else if (followPaused) {
      pillLabel.textContent = `Resume ${target.agentName}`;
      pillBtn.title = "Follow paused after manual editor interaction; click to resume";
    } else {
      pillLabel.textContent = `Following ${target.agentName}`;
      pillBtn.title = "Click to stop following";
    }
  }

  function updateDotOnElement(el, dotClass, entries, insertBeforeSelector = null) {
    const existing = el.querySelector(`.${dotClass}`);
    if (entries && entries.length > 0) {
      const latest = entries[entries.length - 1];
      const dot = existing || doc.createElement("span");
      dot.className = `${dotClass} is-${latest.action}`;
      dot.style.backgroundColor = getPaletteColor(latest.colorIndex);
      const verb = latest.action === "writing" ? "editing" : latest.action;
      dot.title = `${latest.agentName} ${verb}`;
      if (!existing) {
        const beforeEl = insertBeforeSelector ? el.querySelector(insertBeforeSelector) : null;
        if (beforeEl && beforeEl.parentNode === el) el.insertBefore(dot, beforeEl);
        else el.appendChild(dot);
      }
    } else if (existing) {
      existing.remove();
    }
  }

  function syncTabAndTreeIndicators(byPath, touchedPaths = null) {
    if (!doc || typeof doc.querySelectorAll !== "function") return;
    const filterSet = touchedPaths && touchedPaths.length > 0 ? new Set(touchedPaths) : null;

    for (const tabEl of doc.querySelectorAll('.dock-tab[data-panel-id^="file:"]')) {
      const relPath = panelIdToRelPath(tabEl.getAttribute("data-panel-id") || "");
      if (!relPath || (filterSet && !filterSet.has(relPath))) continue;
      updateDotOnElement(tabEl, "dock-tab-agent-dot", byPath.get(relPath), ".dock-tab-title");
    }

    for (const rowEl of doc.querySelectorAll(".tree-file[data-path]")) {
      const relPath = rowEl.getAttribute("data-path") || "";
      if (!relPath || (filterSet && !filterSet.has(relPath))) continue;
      updateDotOnElement(rowEl, "tree-file-agent-dot", byPath.get(relPath), ".dirty-dot, .tree-more-btn");
    }
  }

  async function maybeFollowEvent(ev) {
    if (!followEnabled || followPaused || !ev?.path || ev.phase !== "completed") return;
    if (followAgentId && ev.agentId !== followAgentId) return;
    const wb = ctx.state.workbenchInstance;
    if (!wb) return;
    const seq = ++followSeq;
    try {
      await wb.openFile?.(ev.path, { activate: true, focus: false });
      if (destroyed || seq !== followSeq || !followEnabled || followPaused) return;
      if (Number.isInteger(ev.caretLine) && ev.caretLine >= 1) {
        wb.scrollPathToLine?.(ev.path, ev.caretLine);
      }
      const curSnap = bus.getSnapshot();
      syncTabAndTreeIndicators(curSnap.byPath, [ev.path]);
      renderFollowPill(curSnap);
    } catch {}
  }

  const unsubscribe = bus.subscribe((snap) => {
    if (destroyed) return;
    const wb = ctx.state.workbenchInstance;
    const touched = Array.isArray(snap.touchedPaths) ? snap.touchedPaths : [];
    if (wb?.updateAgentPresence && touched.length > 0) {
      for (const p of touched) {
        const entries = (snap.byPath.get(p) || []).filter(
          (e) => !e.fileLevelOnly && (e.ranges.length > 0 || Number.isInteger(e.caretLine))
        );
        wb.updateAgentPresence(p, entries);
      }
    }
    if (touched.length > 0) syncTabAndTreeIndicators(snap.byPath, touched);
    renderFollowPill(snap);
    if (snap.lastEvent && snap.lastEvent.phase === "completed") {
      void maybeFollowEvent(snap.lastEvent);
    }
  });

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    const snap = bus.getSnapshot();
    unsubscribe();
    const wb = ctx.state.workbenchInstance;
    if (wb?.updateAgentPresence) {
      for (const p of snap.byPath.keys()) wb.updateAgentPresence(p, []);
    }
    if (boundDockRoot) {
      boundDockRoot.removeEventListener("wheel", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("pointerdown", onUserEditorInteraction, true);
      boundDockRoot.removeEventListener("keydown", onUserEditorInteraction, true);
      boundDockRoot = null;
    }
    pillWrap?.remove();
    pillWrap = null;
    syncTabAndTreeIndicators(new Map(), null);
  }

  return {
    getFollowState: () => ({ enabled: followEnabled, paused: followPaused, agentId: followAgentId }),
    setFollowEnabled: (on, agentId = null) => {
      if (destroyed) return;
      followEnabled = Boolean(on);
      followPaused = false;
      if (agentId) followAgentId = agentId;
      renderFollowPill(bus.getSnapshot());
    },
    destroy,
  };
}
