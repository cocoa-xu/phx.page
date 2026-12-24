// ============================================================================
// Orthogonal Agent Presence Event Bus & Stable Multi-Agent Identity Registry
// ============================================================================
// Pure zero-DOM module tracking connected MCP sessions with stable duplicate
// numbering (Codex -> Codex #1 / Codex #2), optional user aliases, per-request
// concurrent same-session tracking, opaque cross-node presenceIds, and
// lightweight Editing Intent queries.

import { REMOTE_CURSOR_PALETTE } from "../ide/editor/cm6_cursor_overlay.js";
import { isSyncablePath } from "../cluster/code_sync_paths.js";
import { assertJailedMcpWorkspacePath, stripBidiAndControl } from "./mcp_policy.js";

const MAX_AGENT_SESSIONS = 32;
const MAX_OPS_PER_SESSION = 12;
const MAX_ACTIVE_ENTRIES = 128;
const INFLIGHT_WATCHDOG_MS = 25_000;
const LINGER_MS = Object.freeze({
  reading: 3000,
  writing: 3600,
  inspecting: 2200,
});

function randomPresenceId() {
  const buf = new Uint8Array(8);
  globalThis.crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i += 1) out += buf[i].toString(16).padStart(2, "0");
  return out;
}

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
  const sessions = new Map(); // agentId -> { agentId, presenceId, baseName, instanceNumber, numbered, customAlias, colorIndex, lastSeenAt, busyReqs }
  const baseNameCounters = new Map(); // lower(baseName) -> highest allocated instanceNumber
  const activeByKey = new Map(); // `${agentId}\0${path}\0${opKey}` -> record
  const listeners = new Set();
  const dirtyPaths = new Set();
  let nextColorSlot = 0;

  function maybeResetBaseCounter(baseKey) {
    for (const s of sessions.values()) {
      if (s.baseName.toLowerCase() === baseKey) return;
    }
    baseNameCounters.delete(baseKey);
  }

  function computeDisplayName(session) {
    if (session.customAlias) return session.customAlias;
    if (session.numbered) return `${session.baseName} #${session.instanceNumber}`;
    return session.baseName;
  }

  function formatSessionPublic(session) {
    let status = "idle";
    let activeOpCount = 0;
    let inFlightCount = session.busyReqs ? session.busyReqs.size : 0;
    for (const rec of activeByKey.values()) {
      if (rec.agentId !== session.agentId) continue;
      activeOpCount += 1;
      if (rec.phase === "started") inFlightCount += 1;
      if (rec.action === "writing") status = "editing";
      else if (rec.action === "reading" && status !== "editing") status = "reading";
    }
    if (status === "idle" && session.busyReqs && session.busyReqs.size > 0) status = "working";
    return {
      agentId: session.agentId,
      presenceId: session.presenceId,
      baseName: session.baseName,
      instanceNumber: session.instanceNumber,
      customAlias: session.customAlias || "",
      agentName: computeDisplayName(session),
      colorIndex: session.colorIndex,
      lastSeenAt: session.lastSeenAt,
      status,
      activeOpCount,
      inFlightCount,
    };
  }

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

  function markExistingBaseNumbered(baseKey) {
    for (const s of sessions.values()) {
      if (s.baseName.toLowerCase() === baseKey && !s.numbered) {
        s.numbered = true;
        for (const rec of activeByKey.values()) {
          if (rec.agentId === s.agentId) {
            rec.agentName = computeDisplayName(s);
            dirtyPaths.add(rec.path);
          }
        }
      }
    }
  }

  function registerSession(rawSessionId, clientInfo = null) {
    const agentId = String(rawSessionId || "").trim() || "default";
    const existing = sessions.get(agentId);
    const hasExplicitName = Boolean(clientInfo && typeof clientInfo === "object" && typeof clientInfo.name === "string" && clientInfo.name.trim());
    const parsedName = hasExplicitName
      ? sanitizeAgentName(clientInfo.name, existing?.baseName || "MCP Agent")
      : (existing?.baseName || "MCP Agent");

    if (existing) {
      if (hasExplicitName && existing.baseName.toLowerCase() !== parsedName.toLowerCase()) {
        const oldBaseKey = existing.baseName.toLowerCase();
        const baseKey = parsedName.toLowerCase();
        const nextNum = (baseNameCounters.get(baseKey) || 0) + 1;
        baseNameCounters.set(baseKey, nextNum);
        existing.baseName = parsedName;
        existing.instanceNumber = nextNum;
        existing.numbered = nextNum > 1;
        maybeResetBaseCounter(oldBaseKey);
        if (nextNum > 1) markExistingBaseNumbered(baseKey);
        for (const rec of activeByKey.values()) {
          if (rec.agentId === agentId) {
            rec.agentName = computeDisplayName(existing);
            dirtyPaths.add(rec.path);
          }
        }
      }
      existing.lastSeenAt = now();
      emitSnapshot(null);
      return formatSessionPublic(existing);
    }

    evictOldestSessionIfFull();
    const baseKey = parsedName.toLowerCase();
    const nextNum = (baseNameCounters.get(baseKey) || 0) + 1;
    baseNameCounters.set(baseKey, nextNum);
    if (nextNum > 1) markExistingBaseNumbered(baseKey);

    const session = {
      agentId,
      presenceId: randomPresenceId(),
      baseName: parsedName,
      instanceNumber: nextNum,
      numbered: nextNum > 1,
      customAlias: "",
      colorIndex: pickColorIndex(),
      lastSeenAt: now(),
      busyReqs: new Set(),
    };
    sessions.set(agentId, session);
    emitSnapshot(null);
    return formatSessionPublic(session);
  }

  function setAgentAlias(rawSessionId, rawAlias) {
    const agentId = String(rawSessionId || "").trim();
    const session = sessions.get(agentId);
    if (!session) return false;
    session.customAlias = typeof rawAlias === "string" ? stripBidiAndControl(rawAlias, 24).replace(/\s+/g, " ").trim() : "";
    const nextName = computeDisplayName(session);
    for (const rec of activeByKey.values()) {
      if (rec.agentId === agentId) {
        rec.agentName = nextName;
        dirtyPaths.add(rec.path);
      }
    }
    emitSnapshot(null);
    return true;
  }

  function getAgentMeta(rawSessionId) {
    const agentId = String(rawSessionId || "").trim() || "default";
    const existing = sessions.get(agentId);
    if (existing) {
      existing.lastSeenAt = now();
      return formatSessionPublic(existing);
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

  function setSessionBusy(rawSessionId, reqKey, busy) {
    const agentId = String(rawSessionId || "").trim() || "default";
    const session = sessions.get(agentId);
    if (!session) return;
    if (!session.busyReqs) session.busyReqs = new Set();
    const rk = String(reqKey || "default");
    const changed = busy ? !session.busyReqs.has(rk) : session.busyReqs.has(rk);
    if (busy) session.busyReqs.add(rk);
    else session.busyReqs.delete(rk);
    if (changed) emitSnapshot(null);
  }

  function pruneSessionOpOverflow(agentId) {
    const completedKeys = [];
    const startedKeys = [];
    for (const [k, rec] of activeByKey.entries()) {
      if (rec.agentId !== agentId) continue;
      if (rec.phase === "completed") completedKeys.push(k);
      else startedKeys.push(k);
    }
    let total = completedKeys.length + startedKeys.length;
    while (total >= MAX_OPS_PER_SESSION) {
      const victim = completedKeys.length > 0 ? completedKeys.shift() : startedKeys.shift();
      if (!victim) break;
      removeEntryByKey(victim);
      total -= 1;
    }
  }

  function buildSnapshot(lastEvent = null, { drainDirty = false } = {}) {
    const byPath = new Map();
    for (const rec of activeByKey.values()) {
      if (!byPath.has(rec.path)) byPath.set(rec.path, []);
      byPath.get(rec.path).push({
        agentId: rec.agentId,
        renderKey: rec.renderKey,
        presenceId: rec.presenceId,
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
    const agents = Array.from(sessions.values()).map(formatSessionPublic);
    return {
      agents,
      workingCount: agents.filter((a) => a.status !== "idle").length,
      inFlightCount: agents.reduce((sum, a) => sum + a.inFlightCount, 0),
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
    const opKey = event.requestId !== undefined && event.requestId !== null && String(event.requestId) ? String(event.requestId) : "default";
    const key = `${meta.agentId}\0${path}\0${opKey}`;
    const prev = activeByKey.get(key);

    if (phase === "failed") {
      if (prev) {
        removeEntryByKey(key);
        return { ...event, agentId: meta.agentId, agentName: meta.agentName, colorIndex: meta.colorIndex, path, action, phase };
      }
      return null;
    }

    // When a write completes on a path, supersede older completed records by this agent
    // and any other agent's ranged records whose line numbers just shifted on disk
    if (phase === "completed" && action === "writing") {
      for (const [k, existingRec] of Array.from(activeByKey.entries())) {
        if (k === key || existingRec.path !== path || existingRec.phase !== "completed") continue;
        if (existingRec.agentId === meta.agentId || !existingRec.fileLevelOnly) {
          removeEntryByKey(k);
        }
      }
    }

    clearEntryTimer(prev);
    const ranges = normalizeRanges(event.ranges);
    const fileLevelOnly = Boolean(event.fileLevelOnly) && ranges.length === 0;
    const caretLine = fileLevelOnly
      ? null
      : Number.isInteger(event.caretLine) && event.caretLine >= 1
        ? event.caretLine
        : ranges.length > 0
          ? ranges[0].fromLine
          : null;

    const caretCol = Number.isInteger(event.caretCol) && event.caretCol >= 1 ? event.caretCol : null;
    const rec = {
      agentId: meta.agentId,
      renderKey: `${meta.agentId}:${opKey}`,
      presenceId: meta.presenceId,
      agentName: meta.agentName,
      colorIndex: meta.colorIndex,
      requestId: opKey,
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

    if (!activeByKey.has(key)) {
      pruneSessionOpOverflow(meta.agentId);
      if (activeByKey.size >= MAX_ACTIVE_ENTRIES) {
        const oldestKey = activeByKey.keys().next().value;
        if (oldestKey) removeEntryByKey(oldestKey);
      }
    }
    activeByKey.set(key, rec);
    dirtyPaths.add(path);
    return {
      agentId: rec.agentId,
      presenceId: rec.presenceId,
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

  function getActiveEditorsForPath(rawPath, { excludeAgentId = "" } = {}) {
    const path = typeof rawPath === "string" ? rawPath.trim() : "";
    if (!path) return [];
    const byAgent = new Map();
    for (const rec of activeByKey.values()) {
      if (rec.path !== path || rec.action !== "writing") continue;
      if (excludeAgentId && rec.agentId === excludeAgentId) continue;
      const cur = byAgent.get(rec.agentId) || { name: rec.agentName, action: "writing", ranges: [] };
      for (const r of rec.ranges) cur.ranges.push([r.fromLine, r.toLine]);
      byAgent.set(rec.agentId, cur);
    }
    return Array.from(byAgent.values());
  }

  // Strictly filtered cross-node broadcast list using opaque presenceId (never mcpSessionId).
  // Prioritizes newest writes over reads so lingering reads never starve active edits.
  function getLocalBroadcastItems({ includeReading = false } = {}) {
    const writes = [];
    const reads = [];
    for (const rec of activeByKey.values()) {
      if (rec.action !== "writing" && !(includeReading && rec.action === "reading")) continue;
      if (!isSyncablePath(rec.path)) continue;
      try { assertJailedMcpWorkspacePath(rec.path); } catch { continue; }
      const item = {
        presenceId: rec.presenceId,
        agentName: rec.agentName,
        action: rec.action,
        path: rec.path,
        ranges: rec.ranges.slice(0, 12),
        caretLine: rec.fileLevelOnly ? null : rec.caretLine,
        fileLevelOnly: rec.fileLevelOnly,
        _ts: rec.timestamp || 0,
      };
      if (rec.action === "writing") writes.push(item);
      else reads.push(item);
    }
    writes.sort((a, b) => b._ts - a._ts);
    reads.sort((a, b) => b._ts - a._ts);
    return [...writes, ...reads].slice(0, 8).map(({ _ts, ...clean }) => clean);
  }

  function removeSession(rawSessionId) {
    const agentId = String(rawSessionId || "").trim();
    if (!agentId) return;
    const prev = sessions.get(agentId);
    sessions.delete(agentId);
    if (prev) maybeResetBaseCounter(prev.baseName.toLowerCase());
    for (const [key, rec] of Array.from(activeByKey.entries())) {
      if (rec.agentId === agentId) removeEntryByKey(key);
    }
    emitSnapshot(null);
  }

  function clearAll() {
    for (const key of Array.from(activeByKey.keys())) removeEntryByKey(key);
    sessions.clear();
    baseNameCounters.clear();
    emitSnapshot(null);
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return {
    registerSession,
    setAgentAlias,
    setSessionBusy,
    getAgentMeta,
    emitEvent: applyActivity,
    emitBatchCompleted: applyBatchCompleted,
    getActiveEditorsForPath,
    getLocalBroadcastItems,
    removeSession,
    clearAll,
    subscribe,
    getSnapshot: () => buildSnapshot(null, { drainDirty: false }),
  };
}
