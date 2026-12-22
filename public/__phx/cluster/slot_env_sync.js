// ============================================================================
// Cluster Per-Slot Environment Synchronization & Controller Epoch MAC Auth
// ============================================================================
// Distributes staged/applied slot environment variables (MESH_MSG_SLOT_ENV)
// from ML-DSA-87 verified control nodes and reports per-node applied state
// (MESH_MSG_NODE_ENV_STATE) with HMAC epoch recovery on controller reload.

import { NODE_ID_RE } from "./core/jcs_and_ids.js";
import {
  CLUSTER_ENV_KEY_RE,
  MAX_SLOT_ENV_EPOCH,
  MAX_SLOT_ENV_VARS,
  MESH_MSG_NODE_ENV_STATE,
  MESH_MSG_SLOT_ENV,
  VALID_ENV_SLOTS,
  VALID_MESH_ROLES,
  envMapsEqual,
  isReservedRuntimeEnvKey,
  isValidClusterPgDbName,
  sanitizeClusterSlotEnv,
  sanitizeSlotEnvConfig,
  sanitizeSlotEnvEpochTag,
  utf8Dec,
  utf8Enc,
} from "./mesh_codec.js";

export function createSlotEnvSyncController({
  getState,
  getPeers,
  getPeer,
  getActiveRemotePg,
  isSlotEnvFallbackExpired,
  clearSlotEnvFallbackTimer,
  reconcileRemotePgProvider,
  sendMeshControlFrame,
  emitMeshState,
  onSlotEnvChange = null,
  signSlotEnvEpoch = null,
  verifySlotEnvEpoch = null,
  log,
}) {
  let localEffectiveSlot = "blue";
  let slotEnvConfig = sanitizeSlotEnvConfig(null);
  let lastSlotEnvEpochTag = "";
  let lastSlotEnvEpochTagEpoch = -1;
  let slotEnvSignSeq = 0;
  let initialSlotEnvSynced = false;
  let localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };

  function getLocalEffectiveSlot() {
    return localEffectiveSlot;
  }

  function getLocalAppliedSlotEnv() {
    return localAppliedSlotEnv;
  }

  function getSlotEnvConfigSnapshot() {
    return sanitizeSlotEnvConfig(slotEnvConfig);
  }

  function getMySlotTargetConfig() {
    const slotKey = VALID_ENV_SLOTS.includes(localEffectiveSlot) ? localEffectiveSlot : "blue";
    return (
      slotEnvConfig?.slots?.[slotKey] || {
        pgProviderNodeId: "",
        env: {},
        stagedEpoch: 0,
        applyEpoch: 0,
      }
    );
  }

  function isLocalEnvStale() {
    const { active, myRole } = getState();
    if (!active || myRole === "db") return false;
    const cfg = getMySlotTargetConfig();
    return (cfg.stagedEpoch || 0) > (localAppliedSlotEnv.epoch || 0);
  }

  function resolveSignedSlotEnvPayload(cfgSnapshot, myGen) {
    const epoch = cfgSnapshot.epoch;
    if (typeof signSlotEnvEpoch !== "function") {
      return { payloadBytes: utf8Enc.encode(JSON.stringify(cfgSnapshot)), isAsync: false };
    }
    if (lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === epoch) {
      return {
        payloadBytes: utf8Enc.encode(
          JSON.stringify({ ...cfgSnapshot, epochTag: lastSlotEnvEpochTag })
        ),
        isAsync: false,
      };
    }
    try {
      const signed = signSlotEnvEpoch(epoch);
      if (signed && typeof signed.then === "function") {
        const promise = signed
          .then((rawTag) => {
            const tag = sanitizeSlotEnvEpochTag(rawTag);
            const st = getState();
            if (
              myGen === st.meshGen &&
              st.active &&
              st.myRole === "control" &&
              slotEnvConfig.epoch === epoch
            ) {
              lastSlotEnvEpochTag = tag;
              lastSlotEnvEpochTagEpoch = tag ? epoch : -1;
            }
            const out = tag ? { ...cfgSnapshot, epochTag: tag } : cfgSnapshot;
            return utf8Enc.encode(JSON.stringify(out));
          })
          .catch(() => utf8Enc.encode(JSON.stringify(cfgSnapshot)));
        return { promise, isAsync: true };
      }
      const tag = sanitizeSlotEnvEpochTag(signed);
      const st = getState();
      if (
        myGen === st.meshGen &&
        st.active &&
        st.myRole === "control" &&
        slotEnvConfig.epoch === epoch
      ) {
        lastSlotEnvEpochTag = tag;
        lastSlotEnvEpochTagEpoch = tag ? epoch : -1;
      }
      const out = tag ? { ...cfgSnapshot, epochTag: tag } : cfgSnapshot;
      return { payloadBytes: utf8Enc.encode(JSON.stringify(out)), isAsync: false };
    } catch {
      return { payloadBytes: utf8Enc.encode(JSON.stringify(cfgSnapshot)), isAsync: false };
    }
  }

  function sendSlotEnvToPeer(peer) {
    const st = getState();
    if (!peer || peer.closed || !peer.channel) return;
    if (!st.active || st.myRole !== "control") return;
    const myGen = st.meshGen;
    const seq = slotEnvSignSeq;
    const cfgSnapshot = sanitizeSlotEnvConfig(slotEnvConfig);
    const epoch = cfgSnapshot.epoch;
    const sendOne = (payloadBytes) => {
      const cur = getState();
      if (myGen !== cur.meshGen || !cur.active || cur.myRole !== "control") return;
      if (peer.closed || !peer.channel || getPeer(peer.nodeId) !== peer) return;
      if (seq !== slotEnvSignSeq || slotEnvConfig.epoch !== epoch) return;
      sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, payloadBytes);
    };
    const resolved = resolveSignedSlotEnvPayload(cfgSnapshot, myGen);
    if (resolved.isAsync) {
      void resolved.promise.then(sendOne);
    } else {
      sendOne(resolved.payloadBytes);
    }
  }

  function broadcastSlotEnvToPeers() {
    const st = getState();
    if (!st.active || st.myRole !== "control") return;
    const myGen = st.meshGen;
    const seq = ++slotEnvSignSeq;
    const cfgSnapshot = sanitizeSlotEnvConfig(slotEnvConfig);
    const epoch = cfgSnapshot.epoch;
    const sendAll = (payloadBytes) => {
      const cur = getState();
      if (myGen !== cur.meshGen || !cur.active || cur.myRole !== "control") return;
      if (seq !== slotEnvSignSeq || slotEnvConfig.epoch !== epoch) return;
      for (const peer of getPeers().values()) {
        if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
          sendMeshControlFrame(peer, MESH_MSG_SLOT_ENV, 0, 0, payloadBytes);
        }
      }
    };
    const resolved = resolveSignedSlotEnvPayload(cfgSnapshot, myGen);
    if (resolved.isAsync) {
      void resolved.promise.then(sendAll);
    } else {
      sendAll(resolved.payloadBytes);
    }
  }

  function sendNodeEnvStateToPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return;
    if (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") return;
    const seenEpoch = slotEnvConfig.epoch || 0;
    const seenEpochTag =
      lastSlotEnvEpochTag && lastSlotEnvEpochTagEpoch === seenEpoch ? lastSlotEnvEpochTag : "";
    const activeRemotePg = getActiveRemotePg();
    const msg = {
      slot: localEffectiveSlot,
      appliedEpoch: localAppliedSlotEnv.epoch || 0,
      seenEpoch,
      seenEpochTag,
      stale: isLocalEnvStale(),
      pgProviderNodeId: localAppliedSlotEnv.pgProviderNodeId || "",
      envKeys: Object.keys(localAppliedSlotEnv.env || {}).sort(),
      pgRemoteNodeId: activeRemotePg?.providerNodeId || "",
      pgRemoteDbName: activeRemotePg?.dbName || "",
    };
    const payloadBytes = utf8Enc.encode(JSON.stringify(msg));
    sendMeshControlFrame(peer, MESH_MSG_NODE_ENV_STATE, 0, 0, payloadBytes);
  }

  function sendNodeEnvStateToPeers() {
    for (const peer of getPeers().values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        sendNodeEnvStateToPeer(peer);
      }
    }
  }

  function hasPendingControlSlotEnv() {
    const { myRole, knownTopologyPeerIds, knownTopologyPeerRoles, revokedNodeIds } = getState();
    if (
      myRole === "control" ||
      myRole === "db" ||
      initialSlotEnvSynced ||
      isSlotEnvFallbackExpired()
    ) {
      return false;
    }
    for (const [pid, role] of knownTopologyPeerRoles.entries()) {
      if (role === "control" && !revokedNodeIds.has(pid)) return true;
    }
    const peers = getPeers();
    for (const peer of peers.values()) {
      if (peer.closed) continue;
      const certRole = peer.session?.peerCert?.role;
      if (certRole === "control") return true;
      if (!certRole && !knownTopologyPeerRoles.has(peer.nodeId)) return true;
    }
    for (const pid of knownTopologyPeerIds) {
      if (revokedNodeIds.has(pid)) continue;
      if (!peers.has(pid) && !knownTopologyPeerRoles.has(pid)) return true;
    }
    return false;
  }

  function emitSlotEnvChange({ apply = false, env = undefined, slot = undefined } = {}) {
    try {
      const cfg = getMySlotTargetConfig();
      const stale = isLocalEnvStale();
      const resolvedSlot = slot !== undefined ? slot : localEffectiveSlot;
      const resolvedEnv =
        env !== undefined
          ? { ...env }
          : apply
            ? { ...localAppliedSlotEnv.env }
            : { ...cfg.env };
      onSlotEnvChange?.({
        slot: resolvedSlot,
        epoch: slotEnvConfig.epoch,
        stagedEpoch: cfg.stagedEpoch || 0,
        applyEpoch: cfg.applyEpoch || 0,
        appliedEpoch: localAppliedSlotEnv.epoch || 0,
        apply: Boolean(apply),
        stale,
        pgProviderNodeId: apply ? localAppliedSlotEnv.pgProviderNodeId : cfg.pgProviderNodeId,
        env: resolvedEnv,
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
      const prev = localAppliedSlotEnv;
      const nextEpoch = cfg.stagedEpoch || 0;
      const changedEffective =
        prev.pgProviderNodeId !== cfg.pgProviderNodeId ||
        !envMapsEqual(prev.env, cfg.env) ||
        nextEpoch > prev.epoch ||
        (wasSynced && prev.slot !== localEffectiveSlot);

      localAppliedSlotEnv = {
        slot: localEffectiveSlot,
        epoch: nextEpoch,
        pgProviderNodeId: cfg.pgProviderNodeId,
        env: { ...cfg.env },
      };
      sendNodeEnvStateToPeers();
      let emittedApply = false;
      if (changedEffective && (nextEpoch > 0 || wasSynced)) {
        emitSlotEnvChange({ apply: true });
        emittedApply = true;
      }
      void reconcileRemotePgProvider();
      return emittedApply;
    }

    const stale = isLocalEnvStale();
    sendNodeEnvStateToPeers();
    if (stale) {
      emitSlotEnvChange({ apply: false });
    }
    return false;
  }

  function stageSlotEnv(slot, { pgProviderNodeId = "", env = {} } = {}) {
    const { active, myRole } = getState();
    if (!active || myRole !== "control") return false;
    const cleanSlot = VALID_ENV_SLOTS.includes(slot) ? slot : "";
    if (!cleanSlot) return false;
    const nextEpoch = slotEnvConfig.epoch + 1;
    const nextCfg = sanitizeSlotEnvConfig(slotEnvConfig);
    nextCfg.epoch = nextEpoch;
    const rawProv = typeof pgProviderNodeId === "string" ? pgProviderNodeId.trim() : "";
    const prevSlot = nextCfg.slots[cleanSlot];
    nextCfg.slots[cleanSlot] = {
      pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
      env: sanitizeClusterSlotEnv(env),
      stagedEpoch: nextEpoch,
      applyEpoch: prevSlot.applyEpoch || 0,
    };
    slotEnvConfig = nextCfg;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function applySlotEnv(slot) {
    const { active, myRole } = getState();
    if (!active || myRole !== "control") return false;
    const cleanSlot = VALID_ENV_SLOTS.includes(slot) ? slot : "";
    if (!cleanSlot) return false;
    const nextEpoch = slotEnvConfig.epoch + 1;
    const nextCfg = sanitizeSlotEnvConfig(slotEnvConfig);
    nextCfg.epoch = nextEpoch;
    const prevSlot = nextCfg.slots[cleanSlot];
    const appliedEp = Math.max(prevSlot.stagedEpoch || 0, nextEpoch);
    nextCfg.slots[cleanSlot] = {
      ...prevSlot,
      env: { ...prevSlot.env },
      stagedEpoch: appliedEp,
      applyEpoch: appliedEp,
    };
    slotEnvConfig = nextCfg;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function setSlotEnvConfig(nextConfig) {
    const { active, myRole } = getState();
    if (!active || myRole !== "control") return false;
    const clean = sanitizeSlotEnvConfig(nextConfig);
    const prevSlots = slotEnvConfig.slots;
    const rawSlots = nextConfig?.slots || {};
    const mode = nextConfig?.mode === "stage" ? "stage" : "apply";
    const nextEpoch = Math.max(slotEnvConfig.epoch + 1, clean.epoch || 1);
    clean.epoch = nextEpoch;

    for (const slot of VALID_ENV_SLOTS) {
      const prev = prevSlots[slot];
      const next = clean.slots[slot];
      const rawEntry = rawSlots[slot];
      const hasExplicitEpochs =
        (Number.isSafeInteger(rawEntry?.stagedEpoch) && rawEntry.stagedEpoch > 0) ||
        (Number.isSafeInteger(rawEntry?.applyEpoch) && rawEntry.applyEpoch > 0);
      if (hasExplicitEpochs) {
        next.stagedEpoch = Math.min(nextEpoch, next.stagedEpoch);
        next.applyEpoch = Math.min(nextEpoch, next.applyEpoch);
        if (
          mode === "apply" &&
          next.stagedEpoch > next.applyEpoch &&
          !rawEntry?.applyEpoch &&
          rawEntry?.stagedEpoch === undefined
        ) {
          next.applyEpoch = next.stagedEpoch;
        }
      } else {
        const changed =
          prev.pgProviderNodeId !== next.pgProviderNodeId || !envMapsEqual(prev.env, next.env);
        if (changed) {
          next.stagedEpoch = nextEpoch;
          next.applyEpoch = mode === "stage" ? prev.applyEpoch || 0 : nextEpoch;
        } else {
          next.stagedEpoch = prev.stagedEpoch || 0;
          next.applyEpoch = prev.applyEpoch || 0;
        }
      }
    }

    slotEnvConfig = clean;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    broadcastSlotEnvToPeers();
    reconcileLocalSlotEnv();
    emitMeshState();
    return true;
  }

  function restoreSlotEnvConfig(savedConfig, savedLocalApplied = null) {
    const { active, myRole } = getState();
    if (!active || myRole !== "control") return false;
    const clean = sanitizeSlotEnvConfig(savedConfig);
    if (clean.epoch < slotEnvConfig.epoch) return false;
    slotEnvConfig = clean;
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    if (savedLocalApplied && typeof savedLocalApplied === "object") {
      const rawProv =
        typeof savedLocalApplied.pgProviderNodeId === "string"
          ? savedLocalApplied.pgProviderNodeId.trim()
          : "";
      localAppliedSlotEnv = {
        slot: VALID_ENV_SLOTS.includes(savedLocalApplied.slot)
          ? savedLocalApplied.slot
          : localEffectiveSlot,
        epoch:
          Number.isSafeInteger(savedLocalApplied.epoch) && savedLocalApplied.epoch >= 0
            ? savedLocalApplied.epoch
            : 0,
        pgProviderNodeId: rawProv && NODE_ID_RE.test(rawProv) ? rawProv : "",
        env: sanitizeClusterSlotEnv(savedLocalApplied.env),
      };
    }
    broadcastSlotEnvToPeers();
    const didEmitApply = reconcileLocalSlotEnv();
    if (
      !didEmitApply &&
      (Object.keys(localAppliedSlotEnv.env).length > 0 ||
        Boolean(localAppliedSlotEnv.pgProviderNodeId))
    ) {
      emitSlotEnvChange({
        apply: true,
        env: { ...localAppliedSlotEnv.env },
        slot: localEffectiveSlot,
      });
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
    // ONLY verified ML-DSA-87 control plane nodes may distribute staged slot env config
    const peerRole = peer.session?.peerCert?.role;
    if (peerRole !== "control") {
      log(
        `[cluster-mesh] Ignored unauthorized slot env config from ${peer.nodeId} (${peerRole || "unknown"})`
      );
      return;
    }
    if (!payload || payload.byteLength > 16 * 1024) return;
    let raw;
    try {
      raw = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    const clean = sanitizeSlotEnvConfig(raw);
    const cleanTag = sanitizeSlotEnvEpochTag(raw?.epochTag);
    if (clean.epoch < slotEnvConfig.epoch) {
      sendNodeEnvStateToPeer(peer);
      return;
    }
    if (initialSlotEnvSynced && clean.epoch === slotEnvConfig.epoch) {
      if (cleanTag && lastSlotEnvEpochTagEpoch !== clean.epoch) {
        lastSlotEnvEpochTag = cleanTag;
        lastSlotEnvEpochTagEpoch = clean.epoch;
      }
      sendNodeEnvStateToPeer(peer);
      return;
    }
    slotEnvConfig = clean;
    lastSlotEnvEpochTag = cleanTag;
    lastSlotEnvEpochTagEpoch = cleanTag ? clean.epoch : -1;
    reconcileLocalSlotEnv();
    emitMeshState();
  }

  function handleNodeEnvState(peer, payload) {
    if (!payload || payload.byteLength > 4096) return;
    let msg;
    try {
      msg = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;
    const slot =
      typeof msg.slot === "string" && VALID_ENV_SLOTS.includes(msg.slot) ? msg.slot : "";
    const appliedEpoch =
      Number.isSafeInteger(msg.appliedEpoch) && msg.appliedEpoch >= 0 ? msg.appliedEpoch : 0;
    const seenEpoch =
      Number.isSafeInteger(msg.seenEpoch) && msg.seenEpoch >= 0 ? msg.seenEpoch : 0;
    const seenEpochTag = sanitizeSlotEnvEpochTag(msg.seenEpochTag);
    const stale = Boolean(msg.stale);
    const rawProvId =
      typeof msg.pgProviderNodeId === "string" ? msg.pgProviderNodeId.trim() : "";
    const pgProviderNodeId = rawProvId && NODE_ID_RE.test(rawProvId) ? rawProvId : "";
    const envKeys = [];
    if (Array.isArray(msg.envKeys)) {
      for (const k of msg.envKeys) {
        if (envKeys.length >= MAX_SLOT_ENV_VARS) break;
        if (typeof k === "string" && CLUSTER_ENV_KEY_RE.test(k) && !isReservedRuntimeEnvKey(k)) {
          envKeys.push(k);
        }
      }
    }
    const rawPgId = typeof msg.pgRemoteNodeId === "string" ? msg.pgRemoteNodeId.trim() : "";
    const pgRemoteNodeId = rawPgId && NODE_ID_RE.test(rawPgId) ? rawPgId : "";
    const rawPgDb = typeof msg.pgRemoteDbName === "string" ? msg.pgRemoteDbName.trim() : "";
    const pgRemoteDbName = rawPgDb && isValidClusterPgDbName(rawPgDb) ? rawPgDb : "";
    peer.envState = {
      slot,
      appliedEpoch,
      seenEpoch,
      stale,
      pgProviderNodeId,
      envKeys,
      pgRemoteNodeId,
      pgRemoteDbName,
    };

    const st = getState();
    const peerRole = peer.session?.peerCert?.role || "";
    if (
      st.myRole === "control" &&
      peerRole !== "db" &&
      VALID_MESH_ROLES.has(peerRole) &&
      typeof verifySlotEnvEpoch === "function" &&
      Number.isSafeInteger(seenEpoch) &&
      seenEpoch > slotEnvConfig.epoch &&
      seenEpoch <= MAX_SLOT_ENV_EPOCH &&
      seenEpochTag
    ) {
      const myGen = st.meshGen;
      const candidateEpoch = seenEpoch;
      const candidateTag = seenEpochTag;
      const adoptVerifiedEpoch = (verified) => {
        if (verified !== true) return;
        const cur = getState();
        if (myGen !== cur.meshGen || !cur.active || cur.myRole !== "control") return;
        if (peer.closed || getPeer(peer.nodeId) !== peer) return;
        if (candidateEpoch <= slotEnvConfig.epoch || candidateEpoch > MAX_SLOT_ENV_EPOCH) return;
        slotEnvConfig = {
          ...slotEnvConfig,
          epoch: candidateEpoch,
        };
        lastSlotEnvEpochTag = candidateTag;
        lastSlotEnvEpochTagEpoch = candidateEpoch;
        emitMeshState();
      };
      try {
        const res = verifySlotEnvEpoch(candidateEpoch, candidateTag);
        if (res && typeof res.then === "function") {
          void res.then(adoptVerifiedEpoch).catch(() => {});
        } else {
          adoptVerifiedEpoch(res);
        }
      } catch {}
    }
    emitMeshState();
  }

  function resetForStart(role) {
    if (role === "control") {
      initialSlotEnvSynced = true;
      const curCfg = getMySlotTargetConfig();
      localAppliedSlotEnv = {
        slot: localEffectiveSlot,
        epoch: curCfg.stagedEpoch || 0,
        pgProviderNodeId: curCfg.pgProviderNodeId || "",
        env: { ...(curCfg.env || {}) },
      };
    } else {
      initialSlotEnvSynced = false;
      localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };
    }
  }

  function resetOnStop() {
    const hadAppliedEnv = Object.keys(localAppliedSlotEnv.env || {}).length > 0;
    slotEnvConfig = sanitizeSlotEnvConfig(null);
    lastSlotEnvEpochTag = "";
    lastSlotEnvEpochTagEpoch = -1;
    slotEnvSignSeq += 1;
    initialSlotEnvSynced = false;
    localAppliedSlotEnv = { slot: "", epoch: 0, pgProviderNodeId: "", env: {} };
    return { hadAppliedEnv };
  }

  return {
    getLocalEffectiveSlot,
    getLocalAppliedSlotEnv,
    getSlotEnvConfigSnapshot,
    isLocalEnvStale,
    sendSlotEnvToPeer,
    sendNodeEnvStateToPeer,
    sendNodeEnvStateToPeers,
    hasPendingControlSlotEnv,
    emitSlotEnvChange,
    stageSlotEnv,
    applySlotEnv,
    setSlotEnvConfig,
    restoreSlotEnvConfig,
    setLocalEffectiveSlot,
    handleSlotEnvMsg,
    handleNodeEnvState,
    resetForStart,
    resetOnStop,
  };
}
