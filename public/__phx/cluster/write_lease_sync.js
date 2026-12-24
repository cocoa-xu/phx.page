// ============================================================================
// Linearizable Per-Pool, Per-Path Write Lease Coordinator & Client (0x29/0x2A)
// ============================================================================
// Serializes concurrent MCP file mutations across same-pool code-sync nodes
// over the authenticated PQC AEAD mesh with coordinator verification, same-tag
// ACLs, lease renewal/fencing, cancel/orphan recovery, and anti-starvation caps.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { CODE_SYNC_ROLES, isValidTag, HEX64_RE, MAX_CODE_EPOCH, MAX_SYNC_PATH_LEN } from "./code_sync_constants.js";
import { isSyncablePath, cmpAscii } from "./code_sync_paths.js";
import { stripCursorCtrl } from "./peer_label.js";
import { MESH_MSG_WRITE_LEASE_REQ, MESH_MSG_WRITE_LEASE_ACK, utf8Dec, utf8Enc } from "./mesh_codec.js";

const ID_RE = /^[a-z0-9_-]{4,64}$/i;
const REV_RE = /^rev_[0-9a-f]{16}$/i;
const MAX_LEASE_PATHS = 32;
const MAX_LEASES_PER_PEER = 32;
const MAX_ACTIVE_LEASES = 128;
const MAX_WAITERS = 32;
const MAX_WAITERS_PER_PEER = 4;
const MAX_COMMITTED_META = 256;
const COMMITTED_META_TTL_MS = 120_000;
const LEASE_TTL_MS = 35_000;
const DEFAULT_WAIT_TIMEOUT_MS = 15_000;

export function selectPoolWriteCoordinator(state, meshStatus = null) {
  const ac = state?.activeCluster || null;
  const meshActive = Boolean(meshStatus?.active || state?.mesh?.active);
  if (!ac || !ac.nodeId || !CODE_SYNC_ROLES.has(ac.role || (ac.isController ? "control" : "web"))) {
    return { needed: false, tag: "", coordinatorNodeId: "", isSelfCoordinator: false, samePoolPeerIds: [] };
  }
  if (state?.connectionState !== "connected" && !meshActive) {
    return { needed: false, tag: "", coordinatorNodeId: "", isSelfCoordinator: false, samePoolPeerIds: [] };
  }
  const localTag = String(
    getEffectiveNodeVariant({ nodeId: ac.nodeId, variant: ac.variant || "blue" }, state.routingPolicy) || ""
  ).toLowerCase();
  if (!isValidTag(localTag)) {
    return { needed: false, tag: "", coordinatorNodeId: "", isSelfCoordinator: false, samePoolPeerIds: [] };
  }

  const byId = new Map();
  const selfRole = ac.role || (ac.isController ? "control" : "web");
  byId.set(ac.nodeId, { nodeId: ac.nodeId, role: selfRole, label: stripCursorCtrl(ac.label || ac.nodeId, 24) || ac.nodeId });

  for (const n of Array.isArray(state?.nodes) ? state.nodes : []) {
    if (!n || !NODE_ID_RE.test(String(n.nodeId || "")) || !CODE_SYNC_ROLES.has(n.role) || n.online === false) continue;
    const pTag = String(getEffectiveNodeVariant({ nodeId: n.nodeId, variant: n.variant || "blue" }, state.routingPolicy) || "").toLowerCase();
    if (pTag !== localTag) continue;
    byId.set(n.nodeId, { nodeId: n.nodeId, role: n.role, label: stripCursorCtrl(n.label || n.nodeId, 24) || n.nodeId });
  }

  // Keep same-pool PQC peers visible during transient signaling WS reconnects
  const peerStates = meshStatus?.peerStates || state?.mesh?.peerStates || null;
  if (peerStates && typeof peerStates === "object") {
    for (const [pid, ps] of Object.entries(peerStates)) {
      if (!NODE_ID_RE.test(pid) || byId.has(pid)) continue;
      if (ps?.pqcState !== "pqc_ready" && ps?.pqcState !== "beam_linked") continue;
      const pSlot = String(ps.slot || "").toLowerCase();
      if (pSlot && pSlot !== localTag) continue;
      byId.set(pid, { nodeId: pid, role: "web", label: stripCursorCtrl(pid, 24) || pid });
    }
  }

  const samePool = Array.from(byId.values()).sort((a, b) => {
    const rA = a.role === "control" ? 0 : 1;
    const rB = b.role === "control" ? 0 : 1;
    return rA !== rB ? rA - rB : cmpAscii(a.nodeId, b.nodeId);
  });
  const samePoolPeerIds = samePool.filter((n) => n.nodeId !== ac.nodeId).map((n) => n.nodeId);
  const coordinatorNodeId = samePool[0].nodeId;
  return {
    needed: samePoolPeerIds.length > 0,
    tag: localTag,
    coordinatorNodeId,
    isSelfCoordinator: coordinatorNodeId === ac.nodeId,
    samePoolPeerIds,
    selfLabel: byId.get(ac.nodeId)?.label || ac.nodeId,
  };
}

function validateLeasePaths(rawPaths) {
  if (!Array.isArray(rawPaths) || rawPaths.length === 0) return { ok: false, paths: [], error: "Empty write lease paths" };
  if (rawPaths.length > MAX_LEASE_PATHS) return { ok: false, paths: [], error: `Too many write lease paths (max ${MAX_LEASE_PATHS})` };
  const uniq = new Set();
  for (const p of rawPaths) {
    if (typeof p !== "string") return { ok: false, paths: [], error: "Invalid write lease path type" };
    const clean = p.trim();
    if (!clean || clean.length > MAX_SYNC_PATH_LEN || !isSyncablePath(clean)) {
      return { ok: false, paths: [], error: `Unsyncable write lease path (${clean.slice(0, 64)})` };
    }
    uniq.add(clean);
  }
  return { ok: true, paths: Array.from(uniq).sort(cmpAscii), error: "" };
}

function sanitizeCommittedMap(rawMap, fallbackAuthorNodeId, fallbackAuthorLabel, codeHash, maxLamportCap, nowMs) {
  const out = Object.create(null);
  if (!rawMap || typeof rawMap !== "object" || Array.isArray(rawMap)) return out;
  const entries = Object.entries(rawMap);
  if (entries.length > MAX_LEASE_PATHS) return out;
  const cleanHash = typeof codeHash === "string" && HEX64_RE.test(codeHash) ? codeHash.toLowerCase() : "";
  const cap = Number.isSafeInteger(maxLamportCap) && maxLamportCap > 0 ? Math.min(MAX_CODE_EPOCH, maxLamportCap) : MAX_CODE_EPOCH;
  for (const [rawPath, info] of entries) {
    const p = typeof rawPath === "string" ? rawPath.trim() : "";
    if (!p || p.length > MAX_SYNC_PATH_LEN || !isSyncablePath(p) || !info || typeof info !== "object") continue;
    const deleted = Boolean(info.deleted);
    const sha256 = !deleted && typeof info.sha256 === "string" && HEX64_RE.test(info.sha256) ? info.sha256.toLowerCase() : "";
    const revision = !deleted && typeof info.revision === "string" && REV_RE.test(info.revision) ? info.revision.toLowerCase() : "";
    if (!deleted && !sha256 && !revision) continue;
    const rawLamport = Number(info.pathLamport);
    const pathLamport = Number.isSafeInteger(rawLamport) && rawLamport > 0 ? Math.min(rawLamport, cap) : 0;
    const authorNodeId = NODE_ID_RE.test(String(info.authorNodeId || "")) ? String(info.authorNodeId) : fallbackAuthorNodeId;
    const authorLabel = stripCursorCtrl(info.authorLabel || fallbackAuthorLabel || authorNodeId, 24) || authorNodeId;
    out[p] = {
      deleted, sha256, revision, pathLamport, codeHash: cleanHash,
      authorNodeId, authorLabel, committedAtMs: nowMs,
    };
  }
  return out;
}

export function createWriteLeaseSyncController({
  getState, getPeer, sendMeshControlFrame, getCoordinatorContext = null, now = () => Date.now(),
}) {
  const activeLeases = new Map(); // `${tag}\0${path}` -> { leaseId, holderNodeId, expiresAtMs, timer }
  const waiters = []; // { tag, paths, holderNodeId, reqId, timer, settle }
  const committedByKey = new Map(); // `${tag}\0${path}` -> meta
  const pendingReqs = new Map(); // reqId -> { coordinatorNodeId, tag, timer, resolve, reject }
  let seq = 0;

  const peerRoleOf = (peer) => peer?.session?.peerCert?.role || "";
  const isPeerReady = (peer) =>
    Boolean(peer && !peer.closed && peer.channel && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked"));
  const nextId = (prefix) => `${prefix}_${(++seq).toString(36)}_${Math.random().toString(36).slice(2, 8)}`;

  function sendJson(peer, msgType, obj) {
    if (!isPeerReady(peer)) return false;
    try { sendMeshControlFrame(peer, msgType, 0, 0, utf8Enc.encode(JSON.stringify(obj))); return true; }
    catch { return false; }
  }

  function recordCommittedMeta(tag, path, meta) {
    const key = `${tag}\0${path}`;
    if (committedByKey.has(key)) committedByKey.delete(key);
    else if (committedByKey.size >= MAX_COMMITTED_META) {
      const oldest = committedByKey.keys().next().value;
      if (oldest) committedByKey.delete(oldest);
    }
    committedByKey.set(key, meta);
  }

  function snapshotLatestByPath(tag, paths) {
    const t = now();
    const out = Object.create(null);
    for (const p of paths) {
      const key = `${tag}\0${p}`;
      const meta = committedByKey.get(key);
      if (!meta) continue;
      if (t - meta.committedAtMs > COMMITTED_META_TTL_MS) { committedByKey.delete(key); continue; }
      out[p] = { ...meta };
    }
    return out;
  }

  function pruneExpiredLeases() {
    const t = now();
    let freed = false;
    for (const [k, entry] of Array.from(activeLeases.entries())) {
      if (entry.expiresAtMs <= t) {
        if (entry.timer) clearTimeout(entry.timer);
        activeLeases.delete(k);
        freed = true;
      }
    }
    return freed;
  }

  function countActivePathsForPeer(holderNodeId) {
    let n = 0;
    for (const rec of activeLeases.values()) if (rec.holderNodeId === holderNodeId) n += 1;
    return n;
  }

  function countWaitersForPeer(holderNodeId) {
    let n = 0;
    for (const w of waiters) if (w.holderNodeId === holderNodeId) n += 1;
    return n;
  }

  function canGrantAll(tag, paths, beforeWaiterIdx = waiters.length) {
    for (const p of paths) if (activeLeases.has(`${tag}\0${p}`)) return false;
    // Prevent multi-path starvation: never jump ahead of an earlier overlapping waiter in the same tag
    const wantSet = new Set(paths);
    for (let i = 0; i < beforeWaiterIdx; i += 1) {
      const w = waiters[i];
      if (w.tag !== tag) continue;
      if (w.paths.some((p) => wantSet.has(p))) return false;
    }
    return true;
  }

  function grantAll(tag, paths, holderNodeId) {
    const leaseId = nextId("wl");
    const expiresAtMs = now() + LEASE_TTL_MS;
    const keys = paths.map((p) => `${tag}\0${p}`);
    const timer = setTimeout(() => {
      let changed = false;
      for (const k of keys) {
        if (activeLeases.get(k)?.leaseId === leaseId) { activeLeases.delete(k); changed = true; }
      }
      if (changed) pumpWaiters();
    }, LEASE_TTL_MS);
    timer.unref?.();
    const rec = { leaseId, holderNodeId, expiresAtMs, timer };
    for (const k of keys) activeLeases.set(k, rec);
    return { ok: true, leaseId, tag, expiresAtMs, ttlMs: LEASE_TTL_MS, latestByPath: snapshotLatestByPath(tag, paths) };
  }

  function pumpWaiters() {
    pruneExpiredLeases();
    let i = 0;
    while (i < waiters.length) {
      const w = waiters[i];
      if (canGrantAll(w.tag, w.paths, i)) {
        waiters.splice(i, 1);
        if (w.timer) clearTimeout(w.timer);
        w.cleanupAbort?.();
        w.settle(grantAll(w.tag, w.paths, w.holderNodeId));
      } else {
        i += 1;
      }
    }
  }

  function coordinatorAcquire({ tag, paths, holderNodeId, reqId = "", waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS, signal = null }) {
    pruneExpiredLeases();
    if (!isValidTag(tag) || paths.length === 0) return Promise.resolve({ ok: false, error: "Invalid write lease tag or paths" });
    if (signal?.aborted) return Promise.resolve({ ok: false, error: "Cancelled by MCP client" });
    if (activeLeases.size + paths.length > MAX_ACTIVE_LEASES || countActivePathsForPeer(holderNodeId) + paths.length > MAX_LEASES_PER_PEER) {
      return Promise.resolve({ ok: false, error: "Cluster write lease limit reached; retry shortly" });
    }
    if (canGrantAll(tag, paths, waiters.length)) return Promise.resolve(grantAll(tag, paths, holderNodeId));
    if (waiters.length >= MAX_WAITERS || countWaitersForPeer(holderNodeId) >= MAX_WAITERS_PER_PEER) {
      return Promise.resolve({ ok: false, error: "Cluster write coordinator queue is full; retry shortly" });
    }
    const boundedWait = Math.max(500, Math.min(25_000, Number(waitTimeoutMs) || DEFAULT_WAIT_TIMEOUT_MS));
    return new Promise((resolve) => {
      let settled = false;
      const settle = (val) => { if (!settled) { settled = true; resolve(val); } };
      const entry = { tag, paths, holderNodeId, reqId, timer: null, cleanupAbort: null, settle };
      const cancelSelf = (errMsg) => {
        const idx = waiters.indexOf(entry);
        if (idx >= 0) waiters.splice(idx, 1);
        if (entry.timer) clearTimeout(entry.timer);
        entry.cleanupAbort?.();
        settle({ ok: false, error: errMsg });
        pumpWaiters();
      };
      entry.timer = setTimeout(() => cancelSelf("Cluster write lock timed out waiting for concurrent edit to finish; retry shortly"), boundedWait);
      entry.timer.unref?.();
      if (signal) {
        const onAbort = () => cancelSelf("Cancelled by MCP client");
        signal.addEventListener("abort", onAbort, { once: true });
        entry.cleanupAbort = () => signal.removeEventListener("abort", onAbort);
      }
      waiters.push(entry);
    });
  }

  function coordinatorRenew({ tag, leaseId, holderNodeId }) {
    pruneExpiredLeases();
    if (!isValidTag(tag) || !ID_RE.test(String(leaseId || ""))) return { ok: false, error: "Invalid renew request" };
    const matchedKeys = [];
    let prevRec = null;
    for (const [k, rec] of activeLeases.entries()) {
      if (rec.leaseId === leaseId && rec.holderNodeId === holderNodeId && k.startsWith(`${tag}\0`)) {
        matchedKeys.push(k);
        prevRec = rec;
      }
    }
    if (!prevRec || matchedKeys.length === 0) return { ok: false, error: "Write lease expired or lost" };
    if (prevRec.timer) clearTimeout(prevRec.timer);
    const expiresAtMs = now() + LEASE_TTL_MS;
    const timer = setTimeout(() => {
      let changed = false;
      for (const k of matchedKeys) {
        if (activeLeases.get(k)?.leaseId === leaseId) { activeLeases.delete(k); changed = true; }
      }
      if (changed) pumpWaiters();
    }, LEASE_TTL_MS);
    timer.unref?.();
    const nextRec = { leaseId, holderNodeId, expiresAtMs, timer };
    for (const k of matchedKeys) activeLeases.set(k, nextRec);
    return { ok: true, leaseId, tag, expiresAtMs, ttlMs: LEASE_TTL_MS };
  }

  function coordinatorCancel({ tag, reqId, holderNodeId }) {
    if (!reqId) return false;
    let removed = false;
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const w = waiters[i];
      if (w.holderNodeId === holderNodeId && w.reqId === reqId && (!tag || w.tag === tag)) {
        waiters.splice(i, 1);
        if (w.timer) clearTimeout(w.timer);
        w.cleanupAbort?.();
        w.settle({ ok: false, error: "Cancelled by requester" });
        removed = true;
      }
    }
    if (removed) pumpWaiters();
    return removed;
  }

  function coordinatorRelease({ tag, leaseId, holderNodeId, committedByPath, codeHash, authorLabel, maxLamportCap = MAX_CODE_EPOCH }) {
    if (!isValidTag(tag) || !ID_RE.test(String(leaseId || ""))) return { ok: true, held: false };
    const heldPaths = new Set();
    let timerToClear = null;
    for (const [k, rec] of Array.from(activeLeases.entries())) {
      if (rec.leaseId === leaseId && rec.holderNodeId === holderNodeId && k.startsWith(`${tag}\0`)) {
        heldPaths.add(k.slice(tag.length + 1));
        timerToClear = rec.timer;
        activeLeases.delete(k);
      }
    }
    if (timerToClear) clearTimeout(timerToClear);
    if (heldPaths.size === 0) return { ok: true, held: false };
    const cleanCommitted = sanitizeCommittedMap(committedByPath, holderNodeId, authorLabel, codeHash, maxLamportCap, now());
    for (const [p, meta] of Object.entries(cleanCommitted)) {
      if (heldPaths.has(p)) recordCommittedMeta(tag, p, meta);
    }
    pumpWaiters();
    return { ok: true, held: true };
  }

  function handleFrame(peer, msgType, payloadBytes) {
    const st = getState();
    if (!st.active || !isPeerReady(peer)) return;
    if (!CODE_SYNC_ROLES.has(st.myRole) || !CODE_SYNC_ROLES.has(peerRoleOf(peer))) return;
    let data;
    try { data = JSON.parse(utf8Dec.decode(payloadBytes)); } catch { return; }
    if (!data || typeof data !== "object") return;

    if (msgType === MESH_MSG_WRITE_LEASE_REQ) {
      const reqId = typeof data.reqId === "string" && ID_RE.test(data.reqId) ? data.reqId : "";
      const tag = typeof data.tag === "string" ? data.tag.trim().toLowerCase() : "";
      if (!isValidTag(tag)) return;

      // Enforce authoritative same-pool + coordinator check when context provider is wired
      const coordCtx = typeof getCoordinatorContext === "function" ? getCoordinatorContext(tag, peer.nodeId) : null;
      if (coordCtx) {
        if (!coordCtx.localTag || coordCtx.localTag !== tag || coordCtx.peerTag !== tag) {
          if (reqId) sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ok: false, error: "Cross-pool write lease denied" });
          return;
        }
        if (data.action === "acquire" && !coordCtx.isSelfCoordinator) {
          if (reqId) sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ok: false, error: "Not the active pool write coordinator; retry shortly" });
          return;
        }
      }

      if (data.action === "acquire") {
        if (!reqId) return;
        const vp = validateLeasePaths(data.paths);
        if (!vp.ok) { sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ok: false, error: vp.error }); return; }
        void coordinatorAcquire({
          tag, paths: vp.paths, holderNodeId: peer.nodeId, reqId, waitTimeoutMs: data.waitTimeoutMs,
        }).then((res) => {
          const sent = sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ...res });
          if (!sent && res.ok && res.leaseId) {
            coordinatorRelease({ tag, leaseId: res.leaseId, holderNodeId: peer.nodeId });
          }
        });
      } else if (data.action === "renew") {
        if (!reqId) return;
        const res = coordinatorRenew({ tag, leaseId: data.leaseId, holderNodeId: peer.nodeId });
        sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ...res });
      } else if (data.action === "cancel") {
        coordinatorCancel({ tag, reqId, holderNodeId: peer.nodeId });
      } else if (data.action === "release") {
        const cap = Number.isSafeInteger(coordCtx?.maxLamportCap) ? coordCtx.maxLamportCap : MAX_CODE_EPOCH;
        const rel = coordinatorRelease({
          tag, leaseId: data.leaseId, holderNodeId: peer.nodeId,
          committedByPath: data.committedByPath, codeHash: data.codeHash,
          authorLabel: data.authorLabel, maxLamportCap: cap,
        });
        if (reqId) sendJson(peer, MESH_MSG_WRITE_LEASE_ACK, { reqId, ...rel });
      }
      return;
    }

    if (msgType === MESH_MSG_WRITE_LEASE_ACK) {
      const reqId = typeof data.reqId === "string" ? data.reqId : "";
      const pending = pendingReqs.get(reqId);
      if (!pending) {
        // Orphan recovery: if a late grant ACK arrives after local abort/timeout, immediately release it
        const ackTag = typeof data.tag === "string" ? data.tag.trim().toLowerCase() : "";
        if (data.ok === true && ID_RE.test(String(data.leaseId || "")) && isValidTag(ackTag)) {
          sendJson(peer, MESH_MSG_WRITE_LEASE_REQ, { action: "release", tag: ackTag, leaseId: data.leaseId });
        }
        return;
      }
      if (pending.coordinatorNodeId !== peer.nodeId) return;
      clearTimeout(pending.timer);
      pendingReqs.delete(reqId);
      if (data.ok === true) {
        if (!ID_RE.test(String(data.leaseId || ""))) {
          pending.reject(new Error("Invalid leaseId in write coordinator ACK"));
          return;
        }
        const safeLatest = sanitizeCommittedMap(data.latestByPath, peer.nodeId, peer.nodeId, "", MAX_CODE_EPOCH, now());
        pending.resolve({
          ok: true,
          leaseId: data.leaseId,
          expiresAtMs: Number.isFinite(data.expiresAtMs) ? data.expiresAtMs : now() + LEASE_TTL_MS,
          ttlMs: Number.isFinite(data.ttlMs) ? Math.max(5000, Math.min(LEASE_TTL_MS, data.ttlMs)) : LEASE_TTL_MS,
          latestByPath: safeLatest,
        });
      } else {
        pending.reject(new Error(typeof data.error === "string" && data.error ? data.error : "Cluster write lock denied"));
      }
    }
  }

  function sendPendingRpc(peer, coordinatorNodeId, tag, reqObj, timeoutMs, signal) {
    const reqId = nextId("wlr");
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        if (!pendingReqs.has(reqId)) return;
        clearTimeout(timer);
        pendingReqs.delete(reqId);
        if (reqObj.action === "acquire") sendJson(peer, MESH_MSG_WRITE_LEASE_REQ, { action: "cancel", reqId, tag });
        reject(new Error("Cancelled by MCP client"));
      };
      const timer = setTimeout(() => {
        pendingReqs.delete(reqId);
        signal?.removeEventListener?.("abort", onAbort);
        if (reqObj.action === "acquire") sendJson(peer, MESH_MSG_WRITE_LEASE_REQ, { action: "cancel", reqId, tag });
        reject(new Error(`Cluster write lock timed out waiting for coordinator (${coordinatorNodeId})`));
      }, timeoutMs);
      timer.unref?.();
      pendingReqs.set(reqId, {
        coordinatorNodeId, tag, timer,
        resolve: (res) => { signal?.removeEventListener?.("abort", onAbort); resolve(res); },
        reject: (err) => { signal?.removeEventListener?.("abort", onAbort); reject(err); },
      });
      if (signal) signal.addEventListener("abort", onAbort, { once: true });
      if (!sendJson(peer, MESH_MSG_WRITE_LEASE_REQ, { reqId, tag, ...reqObj })) {
        clearTimeout(timer);
        pendingReqs.delete(reqId);
        signal?.removeEventListener?.("abort", onAbort);
        reject(new Error(`Failed to send write lock request to coordinator (${coordinatorNodeId})`));
      }
    });
  }

  async function acquireWriteLease({ coordinatorNodeId, tag, paths, waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS, signal = null } = {}) {
    const st = getState();
    const vp = validateLeasePaths(paths);
    if (!st.active || !CODE_SYNC_ROLES.has(st.myRole)) throw new Error("Cluster mesh is not active");
    if (!isValidTag(tag) || !vp.ok) throw new Error(vp.error || "Invalid write lease parameters");
    if (signal?.aborted) throw new Error("Cancelled by MCP client");

    if (!coordinatorNodeId || coordinatorNodeId === st.myNodeId) {
      const res = await coordinatorAcquire({ tag, paths: vp.paths, holderNodeId: st.myNodeId, waitTimeoutMs, signal });
      if (!res.ok) throw new Error(res.error || "Cluster write lock denied");
      return {
        leaseId: res.leaseId, coordinatorNodeId: st.myNodeId, tag, paths: vp.paths,
        expiresAtMs: res.expiresAtMs, ttlMs: res.ttlMs, latestByPath: res.latestByPath || Object.create(null),
      };
    }

    const peer = getPeer(coordinatorNodeId);
    if (!peer || !isPeerReady(peer) || !CODE_SYNC_ROLES.has(peerRoleOf(peer))) {
      const err = new Error(`Cluster write coordinator (${coordinatorNodeId}) is not ready on PQC mesh; retry shortly`);
      err.code = "COORD_NOT_READY";
      throw err;
    }
    const boundedWait = Math.max(500, Math.min(25_000, Number(waitTimeoutMs) || DEFAULT_WAIT_TIMEOUT_MS));
    const ack = await sendPendingRpc(peer, coordinatorNodeId, tag, { action: "acquire", paths: vp.paths, waitTimeoutMs: boundedWait }, boundedWait + 1500, signal);
    return {
      leaseId: ack.leaseId, coordinatorNodeId, tag, paths: vp.paths,
      expiresAtMs: ack.expiresAtMs, ttlMs: ack.ttlMs, latestByPath: ack.latestByPath || Object.create(null),
    };
  }

  async function renewWriteLease({ coordinatorNodeId, tag, leaseId } = {}) {
    const st = getState();
    if (!st.active || !leaseId || !isValidTag(tag)) return { ok: false, error: "Inactive" };
    if (!coordinatorNodeId || coordinatorNodeId === st.myNodeId) {
      return coordinatorRenew({ tag, leaseId, holderNodeId: st.myNodeId });
    }
    const peer = getPeer(coordinatorNodeId);
    if (!peer || !isPeerReady(peer)) return { ok: false, error: "Coordinator disconnected" };
    try {
      return await sendPendingRpc(peer, coordinatorNodeId, tag, { action: "renew", leaseId }, 4000, null);
    } catch (err) {
      return { ok: false, error: err?.message || "Renew failed" };
    }
  }

  function releaseWriteLease({ coordinatorNodeId, tag, leaseId, committedByPath = null, codeHash = "", authorLabel = "" } = {}) {
    const st = getState();
    if (!leaseId || !isValidTag(tag)) return false;
    if (!coordinatorNodeId || coordinatorNodeId === st.myNodeId) {
      return coordinatorRelease({ tag, leaseId, holderNodeId: st.myNodeId, committedByPath, codeHash, authorLabel }).held;
    }
    const peer = getPeer(coordinatorNodeId);
    if (!peer || !isPeerReady(peer)) return false;
    return sendJson(peer, MESH_MSG_WRITE_LEASE_REQ, { action: "release", tag, leaseId, committedByPath, codeHash, authorLabel });
  }

  function onPolicyOrTagChanged(activeLocalTag = "") {
    const keepTag = String(activeLocalTag || "").toLowerCase();
    let freed = false;
    const clearedTimers = new Set();
    for (const [k, rec] of Array.from(activeLeases.entries())) {
      if (!keepTag || !k.startsWith(`${keepTag}\0`)) {
        if (rec.timer && !clearedTimers.has(rec.timer)) { clearTimeout(rec.timer); clearedTimers.add(rec.timer); }
        activeLeases.delete(k);
        freed = true;
      }
    }
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      if (!keepTag || waiters[i].tag !== keepTag) {
        const w = waiters.splice(i, 1)[0];
        if (w.timer) clearTimeout(w.timer);
        w.cleanupAbort?.();
        w.settle({ ok: false, error: "Pool tag changed" });
      }
    }
    if (freed) pumpWaiters();
  }

  function onPeerDisconnected(peerNodeId) {
    let freed = false;
    const clearedTimers = new Set();
    for (const [k, rec] of Array.from(activeLeases.entries())) {
      if (rec.holderNodeId === peerNodeId) {
        if (rec.timer && !clearedTimers.has(rec.timer)) { clearTimeout(rec.timer); clearedTimers.add(rec.timer); }
        activeLeases.delete(k);
        freed = true;
      }
    }
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      if (waiters[i].holderNodeId === peerNodeId) {
        const w = waiters.splice(i, 1)[0];
        if (w.timer) clearTimeout(w.timer);
        w.cleanupAbort?.();
        w.settle({ ok: false, error: "Requester disconnected" });
      }
    }
    for (const [reqId, p] of Array.from(pendingReqs.entries())) {
      if (p.coordinatorNodeId === peerNodeId) {
        clearTimeout(p.timer);
        pendingReqs.delete(reqId);
        p.reject(new Error("Cluster write coordinator disconnected"));
      }
    }
    if (freed) pumpWaiters();
  }

  function resetOnStop() {
    const clearedTimers = new Set();
    for (const rec of activeLeases.values()) {
      if (rec.timer && !clearedTimers.has(rec.timer)) { clearTimeout(rec.timer); clearedTimers.add(rec.timer); }
    }
    activeLeases.clear();
    while (waiters.length > 0) {
      const w = waiters.pop();
      if (w.timer) clearTimeout(w.timer);
      w.cleanupAbort?.();
      w.settle({ ok: false, error: "Cluster mesh stopped" });
    }
    for (const p of pendingReqs.values()) { clearTimeout(p.timer); p.reject(new Error("Cluster mesh stopped")); }
    pendingReqs.clear();
    committedByKey.clear();
  }

  return { handleFrame, acquireWriteLease, renewWriteLease, releaseWriteLease, onPolicyOrTagChanged, onPeerDisconnected, resetOnStop };
}
