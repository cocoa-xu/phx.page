// Cluster Per-Slot Environment Synchronization & Controller Epoch MAC Auth
// Distributes staged/applied slot env vars (MESH_MSG_SLOT_ENV) from ML-DSA-87
// verified control nodes and reports applied state (MESH_MSG_NODE_ENV_STATE).

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import {
  CLUSTER_ENV_KEY_RE, MAX_SLOT_ENV_EPOCH, MAX_SLOT_ENV_VARS, MESH_MSG_NODE_ENV_STATE,
  MESH_MSG_SLOT_ENV, VALID_ENV_SLOTS, VALID_MESH_ROLES, envMapsEqual, isReservedRuntimeEnvKey,
  isValidClusterPgDbName, sanitizeClusterSlotEnv, sanitizeSlotEnvConfig,
  sanitizeSlotEnvEpochTag, utf8Dec, utf8Enc,
} from "./mesh_codec.js";

const emptyApplied = () => ({ slot: "", epoch: 0, pgProviderNodeId: "", env: {} });
const emptySlotCfg = () => ({ pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 });
const nonNegInt = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : 0);
const cleanMatch = (v, ok) => { const s = typeof v === "string" ? v.trim() : ""; return s && ok(s) ? s : ""; };
const cleanNodeId = (v) => cleanMatch(v, (s) => NODE_ID_RE.test(s));
const isPeerLinkReady = (p) => Boolean(p && !p.closed && (p.pqcState === "pqc_ready" || p.pqcState === "beam_linked"));
const encodeJson = (obj) => utf8Enc.encode(JSON.stringify(obj));
const decodeJson = (payload, maxBytes) => {
  if (!payload || payload.byteLength > maxBytes) return undefined;
  try { return JSON.parse(utf8Dec.decode(payload)); } catch { return undefined; }
};

export function createSlotEnvSyncController({
  getState, getPeers, getPeer, getActiveRemotePg, isSlotEnvFallbackExpired,
  clearSlotEnvFallbackTimer, reconcileRemotePgProvider, sendMeshControlFrame, emitMeshState,
  onSlotEnvChange = null, signSlotEnvEpoch = null, verifySlotEnvEpoch = null, log,
}) {
  let localEffectiveSlot = "blue", slotEnvConfig = sanitizeSlotEnvConfig(null);
  let lastSlotEnvEpochTag = "", lastSlotEnvEpochTagEpoch = -1, slotEnvSignSeq = 0;
  let initialSlotEnvSynced = false, localAppliedSlotEnv = emptyApplied();

  const isActiveControl = (st = getState()) => Boolean(st.active && st.myRole === "control");
  const setEpochTag = (tag = "", epoch = -1) => { lastSlotEnvEpochTag = tag; lastSlotEnvEpochTagEpoch = tag ? epoch : -1; };
  const getLocalEffectiveSlot = () => localEffectiveSlot;
  const getLocalAppliedSlotEnv = () => localAppliedSlotEnv;
  const getSlotEnvConfigSnapshot = () => sanitizeSlotEnvConfig(slotEnvConfig);
  const getMySlotTargetConfig = () =>
    slotEnvConfig?.slots?.[VALID_ENV_SLOTS.includes(localEffectiveSlot) ? localEffectiveSlot : "blue"] || emptySlotCfg();
  const isLocalEnvStale = () => {
    const { active, myRole } = getState();
    return Boolean(active && myRole !== "db" && (getMySlotTargetConfig().stagedEpoch || 0) > (localAppliedSlotEnv.epoch || 0));
  };

  function dispatchSlotEnv(bumpSeq, deliverFn) {
    const st = getState();
    if (!isActiveControl(st)) return;
    const myGen = st.meshGen;
    const seq = bumpSeq ? ++slotEnvSignSeq : slotEnvSignSeq;
    const cfg = sanitizeSlotEnvConfig(slotEnvConfig);
    const epoch = cfg.epoch;
    const deliver = (bytes) => {
      const cur = getState();
      if (myGen === cur.meshGen && isActiveControl(cur) && seq === slotEnvSignSeq && slotEnvConfig.epoch === epoch) {
        deliverFn(bytes);
      }
    };
    if (typeof signSlotEnvEpoch !== "function") return deliver(encodeJson(cfg));
    if (lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === epoch) {
      return deliver(encodeJson({ ...cfg, epochTag: lastSlotEnvEpochTag }));
    }
    const finish = (rawTag) => {
      const tag = sanitizeSlotEnvEpochTag(rawTag);
      const cur = getState();
      if (myGen === cur.meshGen && isActiveControl(cur) && slotEnvConfig.epoch === epoch) setEpochTag(tag, epoch);
      return encodeJson(tag ? { ...cfg, epochTag: tag } : cfg);
    };
    try {
      const signed = signSlotEnvEpoch(epoch);
      if (signed && typeof signed.then === "function") void signed.then(finish).catch(() => encodeJson(cfg)).then(deliver);
      else deliver(finish(signed));
    } catch {
      deliver(encodeJson(cfg));
    }
  }

  function sendSlotEnvToPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return;
    dispatchSlotEnv(false, (bytes) => {
      if (!peer.closed && peer.channel && getPeer(peer.nodeId) === peer) sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, bytes);
    });
  }

  function broadcastSlotEnvToPeers() {
    dispatchSlotEnv(true, (bytes) => {
      for (const peer of getPeers().values()) if (isPeerLinkReady(peer)) sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, bytes);
    });
  }

  function sendNodeEnvStateToPeer(peer) {
    if (!isPeerLinkReady(peer) || !peer.channel) return;
    const seenEpoch = slotEnvConfig.epoch || 0;
    const seenEpochTag = lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === seenEpoch ? lastSlotEnvEpochTag : "";
    const activeRemotePg = getActiveRemotePg();
    sendMeshControlFrame(peer, MESH_MSG_NODE_ENV_STATE, 0, 0, encodeJson({
      slot: localEffectiveSlot, appliedEpoch: localAppliedSlotEnv.epoch || 0,
      seenEpoch, seenEpochTag, stale: isLocalEnvStale(),
      pgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId || "",
      envKeys: Object.keys(localAppliedSlotEnv.env || {}).sort(),
      pgRemoteNodeId: activeRemotePg?.providerNodeId || "",
      pgRemoteDbName: activeRemotePg?.dbName || "",
    }));
  }

  function sendNodeEnvStateToPeers() {
    for (const peer of getPeers().values()) if (isPeerLinkReady(peer)) sendNodeEnvStateToPeer(peer);
  }

  function hasPendingControlSlotEnv() {
    const { myRole, knownTopologyPeerIds, knownTopologyPeerRoles, revokedNodeIds } = getState();
    if (myRole === "control" || myRole === "db" || initialSlotEnvSynced || isSlotEnvFallbackExpired()) return false;
    for (const [pid, role] of knownTopologyPeerRoles.entries()) {
      if (role === "control" && !revokedNodeIds.has(pid)) return true;
    }
    const peers = getPeers();
    for (const peer of peers.values()) {
      if (peer.closed) continue;
      const certRole = peer.session?.peerCert?.role;
      if (certRole === "control" || (!certRole && !knownTopologyPeerRoles.has(peer.nodeId))) return true;
    }
    for (const pid of knownTopologyPeerIds) {
      if (!revokedNodeIds.has(pid) && !peers.has(pid) && !knownTopologyPeerRoles.has(pid)) return true;
    }
    return false;
  }

  function emitSlotEnvChange({ apply = false, env = undefined, slot = undefined } = {}) {
    try {
      const cfg = getMySlotTargetConfig();
      onSlotEnvChange?.({
        slot: slot !== undefined ? slot : localEffectiveSlot, epoch: slotEnvConfig.epoch,
        stagedEpoch: cfg.stagedEpoch || 0, applyEpoch: cfg.applyEpoch || 0,
        appliedEpoch: localAppliedSlotEnv.epoch || 0, apply: Boolean(apply), stale: isLocalEnvStale(),
        pgProviderNodeId: apply ? localAppliedSlotEnv.pgProviderNodeId : cfg.pgProviderNodeId,
        env: env !== undefined ? { ...env } : apply ? { ...localAppliedSlotEnv.env } : { ...cfg.env },
        appliedEnv: { ...localAppliedSlotEnv.env },
        appliedPgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId,
        allSlots: sanitizeSlotEnvConfig(slotEnvConfig),
      });
    } catch {}
  }

  function reconcileLocalSlotEnv() {
    const { active, myRole } = getState();
    if (!active) return false;
    clearSlotEnvFallbackTimer();
    if (myRole === "db") {
      initialSlotEnvSynced = true;
      sendNodeEnvStateToPeers();
      return false;
    }
    const cfg = getMySlotTargetConfig();
    const wasSynced = initialSlotEnvSynced;
    const shouldApplyNow =
      (!wasSynced && myRole !== "control") ||
      (wasSynced && localAppliedSlotEnv.slot !== localEffectiveSlot) ||
      (cfg.applyEpoch || 0) > (localAppliedSlotEnv.epoch || 0);
    initialSlotEnvSynced = true;

    if (shouldApplyNow) {
      const prev = localAppliedSlotEnv, nextEpoch = cfg.stagedEpoch || 0;
      const changedEffective =
        prev.pgProviderNodeId !== cfg.pgProviderNodeId || !envMapsEqual(prev.env, cfg.env) ||
        nextEpoch > prev.epoch || (wasSynced && prev.slot !== localEffectiveSlot);
      localAppliedSlotEnv = {
        slot: localEffectiveSlot, epoch: nextEpoch,
        pgProviderNodeId: cfg.pgProviderNodeId, env: { ...cfg.env },
      };
      sendNodeEnvStateToPeers();
      const emittedApply = Boolean(changedEffective && (nextEpoch > 0 || wasSynced));
      if (emittedApply) emitSlotEnvChange({ apply: true });
      void reconcileRemotePgProvider();
      return emittedApply;
    }
    sendNodeEnvStateToPeers();
    if (isLocalEnvStale()) emitSlotEnvChange({ apply: false });
    return false;
  }

  function commitControlConfig(nextCfg) {
    slotEnvConfig = nextCfg;
    setEpochTag();
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function mutateSingleSlot(slot, updater) {
    if (!isActiveControl() || !VALID_ENV_SLOTS.includes(slot)) return false;
    const nextEpoch = slotEnvConfig.epoch + 1;
    const nextCfg = sanitizeSlotEnvConfig(slotEnvConfig);
    nextCfg.epoch = nextEpoch;
    nextCfg.slots[slot] = updater(nextCfg.slots[slot], nextEpoch);
    return commitControlConfig(nextCfg);
  }

  const stageSlotEnv = (slot, { pgProviderNodeId = "", env = {} } = {}) =>
    mutateSingleSlot(slot, (prev, nextEpoch) => ({
      pgProviderNodeId: cleanNodeId(pgProviderNodeId), env: sanitizeClusterSlotEnv(env),
      stagedEpoch: nextEpoch, applyEpoch: prev.applyEpoch || 0,
    }));

  const applySlotEnv = (slot) =>
    mutateSingleSlot(slot, (prev, nextEpoch) => {
      const appliedEp = Math.max(prev.stagedEpoch || 0, nextEpoch);
      return { ...prev, env: { ...prev.env }, stagedEpoch: appliedEp, applyEpoch: appliedEp };
    });

  function setSlotEnvConfig(nextConfig) {
    if (!isActiveControl()) return false;
    const clean = sanitizeSlotEnvConfig(nextConfig);
    const prevSlots = slotEnvConfig.slots, rawSlots = nextConfig?.slots || {};
    const mode = nextConfig?.mode === "stage" ? "stage" : "apply";
    const nextEpoch = Math.max(slotEnvConfig.epoch + 1, clean.epoch || 1);
    clean.epoch = nextEpoch;

    for (const slot of VALID_ENV_SLOTS) {
      const prev = prevSlots[slot], next = clean.slots[slot], rawEntry = rawSlots[slot];
      const hasExplicitEpochs =
        (Number.isSafeInteger(rawEntry?.stagedEpoch) && rawEntry.stagedEpoch > 0) ||
        (Number.isSafeInteger(rawEntry?.applyEpoch) && rawEntry.applyEpoch > 0);
      if (hasExplicitEpochs) {
        next.stagedEpoch = Math.min(nextEpoch, next.stagedEpoch);
        next.applyEpoch = Math.min(nextEpoch, next.applyEpoch);
        if (mode === "apply" && next.stagedEpoch > next.applyEpoch && !rawEntry?.applyEpoch && rawEntry?.stagedEpoch === undefined) {
          next.applyEpoch = next.stagedEpoch;
        }
      } else {
        const changed = prev.pgProviderNodeId !== next.pgProviderNodeId || !envMapsEqual(prev.env, next.env);
        next.stagedEpoch = changed ? nextEpoch : prev.stagedEpoch || 0;
        next.applyEpoch = changed ? (mode === "stage" ? prev.applyEpoch || 0 : nextEpoch) : prev.applyEpoch || 0;
      }
    }
    return commitControlConfig(clean);
  }

  function restoreSlotEnvConfig(savedConfig, savedLocalApplied = null) {
    if (!isActiveControl()) return false;
    const clean = sanitizeSlotEnvConfig(savedConfig);
    if (clean.epoch < slotEnvConfig.epoch) return false;
    slotEnvConfig = clean;
    setEpochTag();
    if (savedLocalApplied && typeof savedLocalApplied === "object") {
      localAppliedSlotEnv = {
        slot: VALID_ENV_SLOTS.includes(savedLocalApplied.slot) ? savedLocalApplied.slot : localEffectiveSlot,
        epoch: nonNegInt(savedLocalApplied.epoch),
        pgProviderNodeId: cleanNodeId(savedLocalApplied.pgProviderNodeId),
        env: sanitizeClusterSlotEnv(savedLocalApplied.env),
      };
    }
    broadcastSlotEnvToPeers();
    const didEmitApply = reconcileLocalSlotEnv();
    if (!didEmitApply && (Object.keys(localAppliedSlotEnv.env).length > 0 || Boolean(localAppliedSlotEnv.pgProviderNodeId))) {
      emitSlotEnvChange({ apply: true, env: { ...localAppliedSlotEnv.env }, slot: localEffectiveSlot });
      void reconcileRemotePgProvider();
    }
    emitMeshState();
    return true;
  }

  function setLocalEffectiveSlot(slot) {
    const clean = VALID_ENV_SLOTS.includes(slot) ? slot : "blue";
    if (clean === localEffectiveSlot) return;
    localEffectiveSlot = clean;
    const { active, myRole } = getState();
    if (active && (myRole === "control" || initialSlotEnvSynced)) {
      reconcileLocalSlotEnv();
      emitMeshState();
    }
  }

  function handleSlotEnvMsg(peer, payload) {
    // Only verified ML-DSA-87 control plane nodes may distribute staged slot env config
    const peerRole = peer.session?.peerCert?.role;
    if (peerRole !== "control") {
      log(`[cluster-mesh] Ignored unauthorized slot env config from ${peer.nodeId} (${peerRole || "unknown"})`);
      return;
    }
    const raw = decodeJson(payload, 16 * 1024);
    if (raw === undefined) return;
    const clean = sanitizeSlotEnvConfig(raw);
    const cleanTag = sanitizeSlotEnvEpochTag(raw?.epochTag);
    if (clean.epoch < slotEnvConfig.epoch) return sendNodeEnvStateToPeer(peer);
    if (initialSlotEnvSynced && clean.epoch === slotEnvConfig.epoch) {
      if (cleanTag && lastSlotEnvEpochTagEpoch !== clean.epoch) setEpochTag(cleanTag, clean.epoch);
      return sendNodeEnvStateToPeer(peer);
    }
    slotEnvConfig = clean;
    setEpochTag(cleanTag, clean.epoch);
    reconcileLocalSlotEnv();
    emitMeshState();
  }

  function handleNodeEnvState(peer, payload) {
    const msg = decodeJson(payload, 4096);
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
    const seenEpoch = nonNegInt(msg.seenEpoch), seenEpochTag = sanitizeSlotEnvEpochTag(msg.seenEpochTag);
    const envKeys = Array.isArray(msg.envKeys)
      ? msg.envKeys.filter((k) => typeof k === "string" && CLUSTER_ENV_KEY_RE.test(k) && !isReservedRuntimeEnvKey(k)).slice(0, MAX_SLOT_ENV_VARS)
      : [];
    peer.envState = {
      slot: typeof msg.slot === "string" && VALID_ENV_SLOTS.includes(msg.slot) ? msg.slot : "",
      appliedEpoch: nonNegInt(msg.appliedEpoch), seenEpoch, stale: Boolean(msg.stale),
      pgProviderNodeId: cleanNodeId(msg.pgProviderNodeId), envKeys,
      pgRemoteNodeId: cleanNodeId(msg.pgRemoteNodeId),
      pgRemoteDbName: cleanMatch(msg.pgRemoteDbName, isValidClusterPgDbName),
    };

    const st = getState(), peerRole = peer.session?.peerCert?.role || "";
    if (
      st.myRole === "control" && peerRole !== "db" && VALID_MESH_ROLES.has(peerRole) &&
      typeof verifySlotEnvEpoch === "function" &&
      seenEpoch > slotEnvConfig.epoch && seenEpoch <= MAX_SLOT_ENV_EPOCH && seenEpochTag
    ) {
      const myGen = st.meshGen;
      const adoptVerifiedEpoch = (verified) => {
        const cur = getState();
        if (verified !== true || myGen !== cur.meshGen || !isActiveControl(cur) || peer.closed || getPeer(peer.nodeId) !== peer) return;
        if (seenEpoch <= slotEnvConfig.epoch || seenEpoch > MAX_SLOT_ENV_EPOCH) return;
        slotEnvConfig = { ...slotEnvConfig, epoch: seenEpoch };
        setEpochTag(seenEpochTag, seenEpoch);
        emitMeshState();
      };
      try {
        const res = verifySlotEnvEpoch(seenEpoch, seenEpochTag);
        if (res && typeof res.then === "function") void res.then(adoptVerifiedEpoch).catch(() => {});
        else adoptVerifiedEpoch(res);
      } catch {}
    }
    emitMeshState();
  }

  function resetForStart(role) {
    initialSlotEnvSynced = role === "control";
    if (initialSlotEnvSynced) {
      const curCfg = getMySlotTargetConfig();
      localAppliedSlotEnv = {
        slot: localEffectiveSlot, epoch: curCfg.stagedEpoch || 0,
        pgProviderNodeId: curCfg.pgProviderNodeId || "", env: { ...(curCfg.env || {}) },
      };
    } else {
      localAppliedSlotEnv = emptyApplied();
    }
  }

  function resetOnStop() {
    const hadAppliedEnv = Object.keys(localAppliedSlotEnv.env || {}).length > 0;
    slotEnvConfig = sanitizeSlotEnvConfig(null);
    setEpochTag();
    slotEnvSignSeq += 1;
    initialSlotEnvSynced = false;
    localAppliedSlotEnv = emptyApplied();
    return { hadAppliedEnv };
  }

  return {
    getLocalEffectiveSlot, getLocalAppliedSlotEnv, getSlotEnvConfigSnapshot, isLocalEnvStale,
    sendSlotEnvToPeer, sendNodeEnvStateToPeer, sendNodeEnvStateToPeers, hasPendingControlSlotEnv,
    emitSlotEnvChange, stageSlotEnv, applySlotEnv, setSlotEnvConfig, restoreSlotEnvConfig,
    setLocalEffectiveSlot, handleSlotEnvMsg, handleNodeEnvState, resetForStart, resetOnStop,
  };
}
