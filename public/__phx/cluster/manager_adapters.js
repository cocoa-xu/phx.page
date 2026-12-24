// ============================================================================
// phx.page Cluster Manager Runtime Adapters (P2pHost, Mesh, Code Sync & Env)
// ============================================================================
// Owns wiring for P2pHost, ClusterMesh, and CodeSyncEngine, delegating live
// peer lists directly to P2pHost, live slot env state directly to ClusterMesh,
// and durable rebase/tag-sync state directly to the cluster vault store.

import { CLUSTER_ID_RE, isValidTag, base64UrlToBytes, bytesToBase64Url } from "./core/jcs_and_ids.js";
import { createSlotEnvEpochAuth, getEffectiveNodeVariant, verifyTagRebaseCmd } from "./crypto_identity.js";
import { signTagRebaseCmd, signViewerHostAuth } from "./crypto_sign.js";
import { CODE_SYNC_ROLES } from "./code_sync_constants.js";
import { resolveRecordRootPubHash } from "./policy_controller.js";
import { selectPoolWriteCoordinator } from "./write_lease_sync.js";

function makeClusterHostSigner(record) {
  const secB64 = record?.nodeIdentity?.nodeSecretKeyB64;
  if (!record?.nodeCert || typeof secB64 !== "string" || !secB64) return null;
  const secBytes = base64UrlToBytes(secB64);
  return { nodeCert: record.nodeCert, signHostAuth: (params) => signViewerHostAuth(secBytes, params) };
}
const cloneSlotEntry = (s) => ({
  pgProviderNodeId: typeof s?.pgProviderNodeId === "string" ? s.pgProviderNodeId : "",
  env: s?.env && typeof s.env === "object" ? { ...s.env } : {},
  stagedEpoch: Number.isSafeInteger(s?.stagedEpoch) && s.stagedEpoch >= 0 ? s.stagedEpoch : 0,
  applyEpoch: Number.isSafeInteger(s?.applyEpoch) && s.applyEpoch >= 0 ? s.applyEpoch : 0,
});
const buildOfflineSlotEnvBase = (saved) => ({
  epoch: Number.isSafeInteger(saved?.epoch) && saved.epoch >= 0 ? saved.epoch : 0,
  slots: { blue: cloneSlotEntry(saved?.slots?.blue), green: cloneSlotEntry(saved?.slots?.green), canary: cloneSlotEntry(saved?.slots?.canary) },
});
const snapshotMeshLocalApplied = (ms, fb = null) => (!ms || typeof ms !== "object" ? fb : {
  slot: ms.localSlot || "blue", epoch: Number.isSafeInteger(ms.appliedEnvEpoch) ? ms.appliedEnvEpoch : 0,
  pgProviderNodeId: typeof ms.appliedPgProviderNodeId === "string" ? ms.appliedPgProviderNodeId : "",
  env: ms.appliedEnv && typeof ms.appliedEnv === "object" ? { ...ms.appliedEnv } : {},
});

export function createManagerAdapters(ctx) {
  const {
    vault, createP2pHost = null, createClusterMesh = null, createCodeSyncEngine = null,
    PcCtor, deferBeamBootstrap = false, getApprovalMode, getActiveClusterId, getActiveNodeId = null,
    getConnectionState, getCachedClusters, getActiveRecordCached, refreshClustersCache, sendClusterWs,
    getState = null,
    onLastViewerLeft, onClusterPgChange = null, onSlotEnvChange = null, onProtocolMismatch = null,
    onRemoteApprovalMode = null, onRemoteEnrollDecision = null, onRemoteAdminCmd = null, emitState, log,
  } = ctx;

  let currentVm = null;
  let p2pHost = null;
  let fallbackHostSnapshot = { viewerCount: 0, activePeers: [], pendingPeers: [] };
  let clusterMesh = null;
  let clusterMeshScopeKey = "";
  let codeSyncVmAdapter = null;
  let codeSyncEngine = null;
  let codeSyncScopeKey = "";
  let pendingCodeSyncSnapshot = null;
  let desiredLocalPgProvider = null; // null | { active: true, dbName }
  // Only holds offline-staged or post-stop (epoch > 0) controller slot env snapshots;
  // while clusterMesh is active, clusterMesh itself is the sole owner of live slot env state.
  const offlineSlotEnvByCluster = new Map();

  function readP2pHostSnapshot() {
    const src = p2pHost && typeof p2pHost.getState === "function" ? p2pHost.getState() : fallbackHostSnapshot;
    return {
      viewerCount: Number(src?.viewerCount) || 0,
      activePeers: Array.isArray(src?.activePeers) ? src.activePeers.map((p) => ({ ...p })) : [],
      pendingPeers: Array.isArray(src?.pendingPeers) ? src.pendingPeers.map((p) => ({ ...p })) : [],
    };
  }

  function clearFallbackHostSnapshot() {
    fallbackHostSnapshot = { viewerCount: 0, activePeers: [], pendingPeers: [] };
  }

  function ensureP2pHostInstance() {
    if (p2pHost || typeof createP2pHost !== "function") return p2pHost;
    p2pHost = createP2pHost({
      vm: currentVm,
      getVm: () => currentVm,
      approvalMode: getApprovalMode(),
      onStateChange: (st) => {
        fallbackHostSnapshot = {
          viewerCount: Number(st?.viewerCount) || 0,
          activePeers: Array.isArray(st?.activePeers) ? st.activePeers.map((p) => ({ ...p })) : [],
          pendingPeers: Array.isArray(st?.pendingPeers) ? st.pendingPeers.map((p) => ({ ...p })) : [],
        };
        clusterMesh?.publishLocalGuestRoster?.(fallbackHostSnapshot);
        onLastViewerLeft?.();
        emitState();
      },
      onLog: (line) => log(line),
    });
    return p2pHost;
  }

  function destroyCodeSyncEngine() {
    if (!codeSyncEngine) return;
    try { codeSyncEngine.destroy(); } catch {}
    codeSyncEngine = null;
    codeSyncScopeKey = "";
    try { codeSyncVmAdapter?.onCodeSyncEngineChanged?.(null); } catch {}
  }

  function ensureCodeSyncEngine(rec, meshInst) {
    if (!rec || !meshInst || typeof createCodeSyncEngine !== "function") return null;
    const cid = rec.clusterId || "";
    const nid = rec.nodeIdentity?.nodeId || "";
    const role = rec.nodeCert?.payload?.role || (rec.isController ? "control" : "web");
    if (!cid || !nid || !CODE_SYNC_ROLES.has(role)) {
      destroyCodeSyncEngine();
      return null;
    }
    const isCtrl = Boolean(role === "control" && rec.isController && rec.rootKeypair?.rootSecretKeyB64);
    const scopeKey = `${cid}|${nid}|${role}|${isCtrl ? "ctrl" : "member"}`;
    if (codeSyncEngine && codeSyncScopeKey === scopeKey) return codeSyncEngine;
    destroyCodeSyncEngine();

    const selfVariant = rec.nodeCert?.payload?.variant || "blue";
    const localTag = getEffectiveNodeVariant({ nodeId: nid, variant: selfVariant }, rec.routingPolicy || null);
    const initialRebaseEpoch =
      Number.isSafeInteger(rec.controllerRebaseEpoch) && rec.controllerRebaseEpoch >= 0
        ? rec.controllerRebaseEpoch : 0;
    const initialTagCodeState =
      rec.persistedTagCodeState && typeof rec.persistedTagCodeState === "object"
        ? { ...rec.persistedTagCodeState } : {};
    const initialVerifiedRebaseCmds = {};
    if (rec.verifiedRebaseCmds && typeof rec.verifiedRebaseCmds === "object") {
      for (const [t, item] of Object.entries(rec.verifiedRebaseCmds)) {
        if (!item || !item.payload || typeof item.sigB64 !== "string") continue;
        try { initialVerifiedRebaseCmds[t] = { payload: item.payload, sigBytes: base64UrlToBytes(item.sigB64) }; } catch {}
      }
    }

    const signRebaseFn =
      isCtrl && rec.rootKeypair?.rootSecretKeyB64 && rec.rootKeypair?.rootPubKeyB64
        ? (fields) =>
            signTagRebaseCmd(
              base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
              base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
              fields
            )
        : null;

    const engine = createCodeSyncEngine({
      clusterId: cid,
      selfNodeId: nid,
      selfRole: role,
      selfVariant,
      isController: isCtrl,
      localTag: isValidTag(localTag) ? localTag : "blue",
      routingPolicy: rec.routingPolicy || null,
      expectedRootPubHash: resolveRecordRootPubHash(rec),
      initialRebaseEpoch,
      initialTagCodeState,
      initialVerifiedRebaseCmds,
      vm: codeSyncVmAdapter,
      transport: {
        sendFrame: (peerId, msgType, streamId, payload, opts) =>
          meshInst.sendTagCodeFrame?.(peerId, msgType, streamId, payload, opts) ?? Promise.resolve(false),
        broadcastFrame: (msgType, payload, opts) =>
          meshInst.broadcastTagCodeFrame?.(msgType, payload, opts) ?? Promise.resolve([]),
        getPeers: () => meshInst.getCodeSyncPeers?.() || [],
        getTopologyPeerCount: () => meshInst.getKnownTopologyCodeSyncPeerCount?.() ?? 0,
      },
      signRebaseCmd: signRebaseFn,
      verifyRebaseCmd: (payload, sigBytes, opts) => verifyTagRebaseCmd(payload, sigBytes, opts),
      onRebaseEpochAdvance: (nextEpoch) => {
        void vault
          .updateCluster(
            cid,
            (cur) => ({ ...cur, controllerRebaseEpoch: Math.max(cur.controllerRebaseEpoch || 0, nextEpoch) }),
            { nodeId: nid, pinTab: false }
          )
          .then(() => refreshClustersCache())
          .catch(() => {});
      },
      onPersistTagCodeState: (persisted) => {
        if (!persisted || typeof persisted !== "object") return;
        const nextTagStates =
          persisted.tagCodeState && typeof persisted.tagCodeState === "object" ? persisted.tagCodeState : {};
        const nextEncodedCmds = {};
        if (persisted.verifiedRebaseCmds && typeof persisted.verifiedRebaseCmds === "object") {
          for (const [t, item] of Object.entries(persisted.verifiedRebaseCmds)) {
            if (!item || !item.payload || !(item.sigBytes instanceof Uint8Array)) continue;
            nextEncodedCmds[t] = { payload: item.payload, sigB64: bytesToBase64Url(item.sigBytes) };
          }
        }
        void vault
          .updateCluster(
            cid,
            (cur) => ({
              ...cur,
              persistedTagCodeState: { ...(cur.persistedTagCodeState || {}), ...nextTagStates },
              verifiedRebaseCmds: { ...(cur.verifiedRebaseCmds || {}), ...nextEncodedCmds },
            }),
            { nodeId: nid, pinTab: false }
          )
          .then(() => refreshClustersCache())
          .catch(() => {});
      },
      onStateChange: (snap) => {
        pendingCodeSyncSnapshot = snap || null;
        try { emitState(); } finally { pendingCodeSyncSnapshot = null; }
      },
      onProtocolMismatch: (info) => {
        try { codeSyncVmAdapter?.onProtocolMismatch?.(info); } catch {}
        try { onProtocolMismatch?.(info); } catch {}
      },
      onCrdtBufferRebound: (path, buf) => { try { codeSyncVmAdapter?.onCrdtBufferRebound?.(path, buf); } catch {} },
      onCrdtBufferClosed: (path, info) => { try { codeSyncVmAdapter?.onCrdtBufferClosed?.(path, info); } catch {} },
      onCrdtExternalConflict: (path, info) => { try { codeSyncVmAdapter?.onCrdtExternalConflict?.(path, info); } catch {} },
      onCrdtRemoteRename: (ev) => { try { codeSyncVmAdapter?.onCrdtRemoteRename?.(ev); } catch {} },
      onCrdtCursorsChange: (path, cursors) => { try { codeSyncVmAdapter?.onCrdtCursorsChange?.(path, cursors); } catch {} },
      onCrdtConvergenceReady: () => { try { codeSyncVmAdapter?.onCrdtConvergenceReady?.(); } catch {} },
      onLog: (line) => log(line),
    });

    meshInst.setTagCodeFrameHandler?.((ev) => { void engine.handleIncomingFrame(ev); });
    meshInst.setCodeSyncPeerHandlers?.({
      onPeerPqcReady: (peerInfo) => engine.handlePeerConnected(peerInfo),
      onPeerDisconnected: (peerId) => engine.handlePeerDisconnected(peerId),
    });
    codeSyncEngine = engine;
    codeSyncScopeKey = scopeKey;
    try { codeSyncVmAdapter?.onCodeSyncEngineChanged?.(engine); } catch {}
    return engine;
  }

  function snapshotActiveMeshSlotEnvBeforeStop() {
    if (!clusterMesh || typeof clusterMesh.getStatus !== "function") return;
    const st = clusterMesh.getStatus();
    if (!st?.active || !st.clusterId || !(st.slotEnvConfig?.epoch > 0)) return;
    const rec = getCachedClusters().find((c) => c.clusterId === st.clusterId);
    if (rec?.isController) {
      offlineSlotEnvByCluster.set(st.clusterId, {
        config: st.slotEnvConfig,
        localApplied: snapshotMeshLocalApplied(st, null),
      });
    }
  }

  function ensureClusterMeshInstance(rec = null) {
    if (typeof createClusterMesh !== "function") return null;
    const cid = rec?.clusterId || getActiveClusterId() || "";
    const role = rec?.nodeCert?.payload?.role || (rec?.isController ? "control" : "web");
    const hasRootSecret = Boolean(role === "control" && rec?.isController && rec?.rootKeypair?.rootSecretKeyB64);
    const scopeKey = `${cid}|${role}|${hasRootSecret ? "ctrl" : "member"}`;
    if (clusterMesh && clusterMeshScopeKey === scopeKey) {
      if (rec) ensureCodeSyncEngine(rec, clusterMesh);
      return clusterMesh;
    }
    if (clusterMesh) {
      snapshotActiveMeshSlotEnvBeforeStop();
      destroyCodeSyncEngine();
      try { clusterMesh.stop(); } catch {}
      clusterMesh = null;
      clusterMeshScopeKey = "";
    }
    let epochAuth = null;
    if (hasRootSecret && CLUSTER_ID_RE.test(cid)) {
      try {
        epochAuth = createSlotEnvEpochAuth({ clusterId: cid, rootSecretKeyB64: rec.rootKeypair.rootSecretKeyB64 });
      } catch (err) {
        log(`[cluster-mesh] Failed deriving slot env epoch MAC (${err?.message || err})`);
      }
    }
    clusterMeshScopeKey = scopeKey;
    clusterMesh = createClusterMesh({
      getVm: () => currentVm,
      RTCPeerConnectionImpl: PcCtor,
      deferBeamBootstrap: Boolean(deferBeamBootstrap),
      sendNodeSignal: (targetNodeId, payload) =>
        sendClusterWs({ type: "signal", target: targetNodeId, payload }),
      ...(epochAuth
        ? { signSlotEnvEpoch: epochAuth.signSlotEnvEpoch, verifySlotEnvEpoch: epochAuth.verifySlotEnvEpoch }
        : {}),
      onMeshStateChange: () => emitState(),
      onClusterPgChange: (pgInfo) => { try { onClusterPgChange?.(pgInfo); } catch {} },
      onSlotEnvChange: (slotEnv) => { try { onSlotEnvChange?.(slotEnv); } catch {} },
      onRemoteApprovalMode: (mode) => { try { onRemoteApprovalMode?.(mode); } catch {} },
      onRemoteGuestDecision: ({ peerId, action, reason }) => {
        if (action === "admit") p2pHost?.admitPeer?.(peerId);
        else if (action === "deny") p2pHost?.denyPeer?.(peerId, reason || "declined");
        else if (action === "kick") void p2pHost?.kickPeer?.(peerId);
      },
      onRemoteEnrollDecision: (ev) => { try { onRemoteEnrollDecision?.(ev); } catch {} },
      onRemoteAdminCmd: (ev) => (typeof onRemoteAdminCmd === "function" ? onRemoteAdminCmd(ev) : Promise.reject(new Error("Unavailable"))),
      getWriteLeaseContext: (tag, peerId) => {
        const st = typeof getState === "function" ? getState() : null, ms = clusterMesh?.getStatus?.() || null;
        const coord = selectPoolWriteCoordinator(st, ms), pn = (st?.nodes || []).find((n) => n?.nodeId === peerId) || null;
        const peerTag = pn ? String(getEffectiveNodeVariant({ nodeId: peerId, variant: pn.variant || "blue" }, st?.routingPolicy) || "").toLowerCase() : String(ms?.peerStates?.[peerId]?.slot || "").toLowerCase();
        const tagEp = Number(codeSyncEngine?.getTagCodeState?.()?.[tag]?.codeEpoch || 0);
        return { localTag: coord.tag, peerTag, isSelfCoordinator: Boolean(coord.isSelfCoordinator), maxLamportCap: tagEp > 0 ? tagEp + 64 : 1_000_000 };
      },
      onStatusLog: (line) => log(line),
    });
    if (rec) ensureCodeSyncEngine(rec, clusterMesh);
    return clusterMesh;
  }

  function syncLocalSlotToMesh(rec, policy) {
    if (!clusterMesh || !rec?.nodeCert?.payload) return;
    const resolvedPolicy = policy || rec.routingPolicy || null;
    const eff = getEffectiveNodeVariant(
      { nodeId: rec.nodeIdentity?.nodeId, variant: rec.nodeCert.payload.variant || "blue" },
      resolvedPolicy
    );
    clusterMesh.setLocalEffectiveSlot?.(eff);
    codeSyncEngine?.handleRoutingPolicyUpdate?.(resolvedPolicy);
  }

  function bindLiveRuntimeOnReady({
    record, clusterId, iceServers, liveNodes, readyCanServeWeb, shareUrl, approvalMode, sendSignal,
  }) {
    if (readyCanServeWeb && shareUrl) {
      ensureP2pHostInstance()?.startClusterNodeMode({
        clusterId, secret: record.viewerKey,
        clusterHostSigner: makeClusterHostSigner(record),
        iceServers, shareUrl, approvalMode, sendSignal,
      });
    }
    const meshInst = ensureClusterMeshInstance(record);
    if (!meshInst || !record?.nodeIdentity?.nodeSecretKeyB64 || !record?.nodeCert) return;
    try {
      const alreadyActive = Boolean(meshInst.isActiveFor?.(clusterId, record.nodeIdentity.nodeId));
      if (!alreadyActive) {
        meshInst.start({
          clusterId, nodeId: record.nodeIdentity.nodeId, role: record.nodeCert?.payload?.role || "web",
          nodeCert: record.nodeCert, nodeSecretKeyB64: record.nodeIdentity.nodeSecretKeyB64,
          rootPubHash: resolveRecordRootPubHash(record), revocationList: record.revocationList || null,
          iceServers, initialApprovalMode: approvalMode, initialApprovalEpoch: record.isController ? 1 : 0,
        });
      } else {
        meshInst.updateLocalCert?.(record.nodeCert);
      }
      meshInst.publishLocalGuestRoster?.(readP2pHostSnapshot());
      if (desiredLocalPgProvider?.active) { try { meshInst.setLocalPgProvider?.(desiredLocalPgProvider); } catch {} }
      // Apply ONLY already-verified cached policy synchronously; incoming msg.routingPolicy
      // is ML-DSA-87 verified via applyIncomingPolicyIfNewer immediately afterwards.
      syncLocalSlotToMesh(record, record.routingPolicy);
      const savedSlotEntry = offlineSlotEnvByCluster.get(clusterId) || null;
      if (!alreadyActive && savedSlotEntry?.config && record.isController) {
        try {
          if (typeof meshInst.restoreSlotEnvConfig === "function") {
            meshInst.restoreSlotEnvConfig(savedSlotEntry.config, savedSlotEntry.localApplied);
          } else meshInst.setSlotEnvConfig?.(savedSlotEntry.config);
        } catch {}
        offlineSlotEnvByCluster.delete(clusterId);
      }
      meshInst.syncTopology(liveNodes, iceServers);
      const syncEngine = ensureCodeSyncEngine(record, meshInst);
      if (syncEngine && !syncEngine.isStarted?.()) void syncEngine.start();
    } catch (err) {
      log(`[cluster-mesh] Failed to start mesh (${err?.message || err})`);
    }
  }

  function mutateSlotEnv(slot, { actionLabel, meshMethod, mode, patchSlot }) {
    const activeRec = getActiveRecordCached();
    if (!activeRec || !activeRec.isController) throw new Error(`Only the control node can ${actionLabel} slot environment settings`);
    const cid = activeRec.clusterId;
    const cleanSlot = ["blue", "green", "canary"].includes(slot) ? slot : "green";
    const meshActive = Boolean(clusterMesh && getConnectionState() === "connected" && clusterMesh.isActiveFor?.(cid, activeRec.nodeIdentity?.nodeId));
    if (meshActive && typeof clusterMesh[meshMethod] === "function") {
      meshMethod === "stageSlotEnv" ? clusterMesh.stageSlotEnv(cleanSlot, patchSlot.stageArgs) : clusterMesh.applySlotEnv(cleanSlot);
      offlineSlotEnvByCluster.delete(cid);
      const updatedCfg = clusterMesh.getStatus?.()?.slotEnvConfig || null;
      emitState();
      return updatedCfg;
    }
    const prevSaved = offlineSlotEnvByCluster.get(cid) || null;
    const meshSlotCfg = meshActive ? clusterMesh.getStatus?.()?.slotEnvConfig : null;
    const nextConfig = buildOfflineSlotEnvBase(meshSlotCfg || prevSaved?.config);
    nextConfig.epoch += 1;
    nextConfig.slots[cleanSlot] = patchSlot.build(nextConfig.slots[cleanSlot], nextConfig.epoch);
    if (meshActive) {
      clusterMesh.setSlotEnvConfig?.({ ...nextConfig, mode });
      offlineSlotEnvByCluster.delete(cid);
      emitState();
      return clusterMesh.getStatus?.()?.slotEnvConfig || nextConfig;
    }
    offlineSlotEnvByCluster.set(cid, { config: nextConfig, localApplied: prevSaved?.localApplied || null });
    emitState();
    return nextConfig;
  }

  function stageSlotEnv(slot, { pgProviderNodeId = "", env = {} } = {}) {
    const cleanProv = typeof pgProviderNodeId === "string" ? pgProviderNodeId.trim() : "";
    const cleanEnv = env && typeof env === "object" && !Array.isArray(env) ? { ...env } : {};
    return mutateSlotEnv(slot, {
      actionLabel: "stage", meshMethod: "stageSlotEnv", mode: "stage",
      patchSlot: {
        stageArgs: { pgProviderNodeId: cleanProv, env: cleanEnv },
        build: (prevSlot, epoch) => ({ pgProviderNodeId: cleanProv, env: cleanEnv, stagedEpoch: epoch, applyEpoch: prevSlot.applyEpoch || 0 }),
      },
    });
  }

  function applySlotEnv(slot) {
    return mutateSlotEnv(slot, {
      actionLabel: "apply", meshMethod: "applySlotEnv", mode: "apply",
      patchSlot: { build: (prevSlot, epoch) => { const appliedEp = Math.max(prevSlot.stagedEpoch || 0, epoch); return { ...prevSlot, stagedEpoch: appliedEp, applyEpoch: appliedEp }; } },
    });
  }

  function stopRuntime() {
    snapshotActiveMeshSlotEnvBeforeStop();
    try { p2pHost?.stop(); } catch {}
    try { clusterMesh?.stop(); } catch {}
    destroyCodeSyncEngine();
    clearFallbackHostSnapshot();
  }

  function setVm(nextVm) {
    const changed = currentVm !== nextVm;
    currentVm = nextVm;
    p2pHost?.setVm?.(nextVm);
    if (changed && nextVm && clusterMesh && getConnectionState() === "connected") {
      void clusterMesh.rebootstrapGuestBeam?.();
    }
    if (changed && nextVm && codeSyncEngine) void codeSyncEngine.notifyVmReady?.();
  }

  function setLocalPgProvider(info) {
    desiredLocalPgProvider = info && info.active ? { active: true, dbName: info.dbName } : null;
    if (clusterMesh && getConnectionState() === "connected") {
      try { return clusterMesh.setLocalPgProvider?.(desiredLocalPgProvider) ?? false; } catch (err) {
        log(`[cluster-mesh] Failed updating local PG provider (${err?.message || err})`);
      }
    }
    return false;
  }

  function getMergedPeers(kind, tsKey) {
    const selfNodeId = (typeof getActiveNodeId === "function" ? getActiveNodeId() : null) || "";
    const snap = readP2pHostSnapshot();
    const localList = kind === "pending" ? snap.pendingPeers : snap.activePeers;
    const seen = new Set();
    const out = [];
    for (const p of localList) {
      if (!p || !p.peerId || seen.has(p.peerId)) continue;
      seen.add(p.peerId);
      out.push({ ...p, hostNodeId: selfNodeId });
    }
    const remoteRosters = clusterMesh?.getPeerOpsSnapshot?.()?.remoteRosters || {};
    for (const [hostId, entry] of Object.entries(remoteRosters)) {
      const list = kind === "pending" ? entry?.pendingPeers : entry?.activePeers;
      for (const p of list || []) {
        if (!p || !p.peerId || seen.has(p.peerId)) continue;
        seen.add(p.peerId);
        out.push({ ...p, hostNodeId: hostId });
      }
    }
    out.sort((a, b) => (a[tsKey] || 0) - (b[tsKey] || 0) || (a.peerId < b.peerId ? -1 : a.peerId > b.peerId ? 1 : 0));
    return out;
  }

  function findRemoteGuestHost(peerId, kind = "pending") {
    const remoteRosters = clusterMesh?.getPeerOpsSnapshot?.()?.remoteRosters || {};
    for (const [hostId, entry] of Object.entries(remoteRosters)) {
      const list = kind === "pending" ? entry?.pendingPeers : entry?.activePeers;
      if ((list || []).some((p) => p && p.peerId === peerId)) return hostId;
    }
    return null;
  }

  function getMergedPendingEnrollments(localApprovals = []) {
    const selfNodeId = (typeof getActiveNodeId === "function" ? getActiveNodeId() : null) || "";
    const seen = new Set();
    const out = [];
    for (const a of localApprovals || []) {
      if (!a || !a.enrollId || seen.has(a.enrollId)) continue;
      seen.add(a.enrollId);
      out.push({ ...a, inviterNodeId: a.inviterNodeId || selfNodeId });
    }
    const remote = clusterMesh?.getPeerOpsSnapshot?.()?.remoteEnrollApprovals || [];
    for (const a of remote) {
      if (!a || !a.enrollId || seen.has(a.enrollId)) continue;
      seen.add(a.enrollId);
      out.push({ ...a });
    }
    out.sort((a, b) => (a.receivedAt || 0) - (b.receivedAt || 0) || (a.enrollId < b.enrollId ? -1 : 1));
    return out;
  }

  function findRemoteEnrollInviter(enrollId) {
    const remote = clusterMesh?.getPeerOpsSnapshot?.()?.remoteEnrollApprovals || [];
    const hit = remote.find((a) => a && a.enrollId === enrollId);
    return hit?.inviterNodeId || null;
  }

  function admitPeerCluster(peerId) {
    if (p2pHost?.admitPeer?.(peerId)) return true;
    const hostId = findRemoteGuestHost(peerId, "pending");
    return Boolean(hostId && clusterMesh?.sendGuestDecision?.(hostId, peerId, "admit"));
  }

  function denyPeerCluster(peerId, reason = "declined") {
    if (p2pHost?.denyPeer?.(peerId, reason)) return true;
    const hostId = findRemoteGuestHost(peerId, "pending");
    return Boolean(hostId && clusterMesh?.sendGuestDecision?.(hostId, peerId, "deny", { reason }));
  }

  function admitAllPendingCluster(expectedPeerIds = null) {
    const merged = getMergedPeers("pending", "requestedAt");
    const ids = Array.isArray(expectedPeerIds)
      ? expectedPeerIds.filter((id) => typeof id === "string")
      : merged.map((p) => p.peerId);
    let count = 0;
    for (const id of ids) {
      if (admitPeerCluster(id)) count += 1;
    }
    return count;
  }

  async function kickPeerCluster(peerId) {
    if (await p2pHost?.kickPeer?.(peerId)) return true;
    const hostId = findRemoteGuestHost(peerId, "active");
    return Boolean(hostId && clusterMesh?.sendGuestDecision?.(hostId, peerId, "kick"));
  }

  function resolveLocalEffectiveTag() {
    const engineTag = codeSyncEngine?.getLocalTag?.();
    if (isValidTag(engineTag)) return engineTag;
    const rec = getActiveRecordCached();
    if (!rec?.nodeCert?.payload) return "";
    return getEffectiveNodeVariant(
      { nodeId: rec.nodeIdentity?.nodeId, variant: rec.nodeCert.payload.variant || "blue" },
      rec.routingPolicy || null
    );
  }

  async function handleLocalSavePool(targetTag) {
    if (!isValidTag(targetTag)) throw new Error("Invalid target tag for save_pool");
    if (resolveLocalEffectiveTag() !== targetTag) return { ok: true, skipped: true, savedPaths: [] };
    const res =
      typeof codeSyncVmAdapter?.savePoolDirtyFiles === "function"
        ? await codeSyncVmAdapter.savePoolDirtyFiles(targetTag)
        : { ok: true, savedPaths: [] };
    return { ok: true, targetTag, savedPaths: res?.savedPaths || [] };
  }

  async function savePoolDirtyFiles(targetTag) {
    if (!isValidTag(targetTag)) throw new Error("Invalid target tag for save_pool");
    const local = await handleLocalSavePool(targetTag);
    const remote =
      clusterMesh && typeof clusterMesh.sendAdminCmd === "function"
        ? await clusterMesh.sendAdminCmd("save_pool", { targetTag })
        : { ok: true, ackedPeers: [] };
    return { ok: true, targetTag, local, remote };
  }

  return {
    readP2pHostSnapshot, clearFallbackHostSnapshot,
    getLocalViewerCount: () => readP2pHostSnapshot().viewerCount,
    getActivePeers: () => getMergedPeers("active", "connectedAt"),
    getPendingPeers: () => getMergedPeers("pending", "requestedAt"),
    getMergedPendingEnrollments, findRemoteEnrollInviter,
    startP2pHostClusterMode: (opts) => ensureP2pHostInstance()?.startClusterNodeMode(opts),
    stopP2pHostWithBye: async (reason, opts) => {
      if (!p2pHost) return;
      try { if (typeof p2pHost.stopWithBye === "function") await p2pHost.stopWithBye(reason, opts); else p2pHost.stop(); } catch {}
    },
    stopP2pHostWithByeSync: (reason, opts) => {
      if (!p2pHost) return;
      try { if (typeof p2pHost.stopWithByeSync === "function") p2pHost.stopWithByeSync(reason, opts); else p2pHost.stop(); } catch {}
    },
    setP2pApprovalMode: (mode) => p2pHost?.setApprovalMode?.(mode),
    publishApprovalMode: (mode) => clusterMesh?.publishApprovalMode?.(mode),
    publishLocalEnrollApprovals: (list) => clusterMesh?.publishLocalEnrollApprovals?.(list),
    sendEnrollDecision: (inviterId, enrollId, action) => clusterMesh?.sendEnrollDecision?.(inviterId, enrollId, action) ?? false,
    hasOnlineControlPeer: () => Boolean(clusterMesh?.hasOnlineControlPeer?.()),
    sendAdminCmd: (cmd, args) => clusterMesh?.sendAdminCmd?.(cmd, args) ?? Promise.reject(new Error("No cluster control peer online")),
    admitPeer: admitPeerCluster, denyPeer: denyPeerCluster, admitAllPending: admitAllPendingCluster, kickPeer: kickPeerCluster,
    disconnectAllPeers: (reason) => p2pHost?.disconnectAllPeers?.(reason),
    notifyViewersReload: (reason) => p2pHost?.notifyViewersReload?.(reason),
    updateClusterSecret: (secret, opts) => p2pHost?.updateClusterSecret?.(secret, opts),
    handleClusterPeerJoined: (peerId, opts) => p2pHost?.handleClusterPeerJoined?.(peerId, opts),
    handleClusterPeerLeft: (peerId) => p2pHost?.handleClusterPeerLeft?.(peerId),
    handleClusterSignal: (peerId, payload) => p2pHost?.handleClusterSignal?.(peerId, payload),
    handleNodeSignal: (from, payload) => { void clusterMesh?.handleNodeSignal?.(from, payload); },
    syncMeshTopology: (nodes, iceServers) => clusterMesh?.syncTopology?.(nodes, iceServers),
    updateMeshLocalCert: (cert) => clusterMesh?.updateLocalCert?.(cert),
    updateMeshRevocations: (revList) => clusterMesh?.updateRevocations?.(revList),
    syncLocalSlotToMesh,
    handleRoutingPolicyUpdate: (policy) => codeSyncEngine?.handleRoutingPolicyUpdate?.(policy),
    bindLiveRuntimeOnReady, stopRuntime, setVm, setLocalPgProvider,
    getVm: () => currentVm, getClusterMesh: () => clusterMesh,
    notifyGuestBeamRestarted: () => { if (clusterMesh && getConnectionState() === "connected") void clusterMesh.rebootstrapGuestBeam?.(); },
    notifyCodeSyncVmReady: () => { void codeSyncEngine?.notifyVmReady?.(); },
    setCodeSyncVmAdapter: (adapter) => {
      codeSyncVmAdapter = adapter || null;
      codeSyncEngine?.setVmAdapter?.(codeSyncVmAdapter);
      try { codeSyncVmAdapter?.onCodeSyncEngineChanged?.(codeSyncEngine); } catch {}
    },
    syncTagFrom: async (targetTag, sourceTag) => {
      if (!codeSyncEngine) throw new Error("Code sync engine is not active");
      return await codeSyncEngine.syncTagFrom(targetTag, sourceTag);
    },
    savePoolDirtyFiles, handleLocalSavePool,
    openCrdtBuffer: (opts) => codeSyncEngine?.openCrdtBuffer?.(opts) ?? null,
    closeCrdtBuffer: (path) => codeSyncEngine?.closeCrdtBuffer?.(path) ?? false,
    renameCrdtBuffer: (oldPath, newPath) => codeSyncEngine?.renameCrdtBuffer?.(oldPath, newPath) ?? false,
    checkpointCrdtSave: (opts) => codeSyncEngine?.checkpointCrdtSave?.(opts) ?? null,
    getOpenCrdtBuffer: (path) => codeSyncEngine?.getOpenCrdtBuffer?.(path) ?? null,
    getDirtyOpenCount: (tag) => codeSyncEngine?.getDirtyOpenCount?.(tag) ?? 0,
    getCodeSyncEngine: () => codeSyncEngine,
    notifyLocalCodeChange: (relPaths = []) => codeSyncEngine?.noteLocalChange?.(relPaths),
    refreshCodeSyncManifest: () => codeSyncEngine?.rescanLocalManifestSilently?.(),
    flushLocalCodeSync: async (opts = {}) => (codeSyncEngine ? await codeSyncEngine.flushLocal(opts) : null),
    getTagCodeState: () => (codeSyncEngine ? codeSyncEngine.getTagCodeState() : {}),
    getTagReleaseStatus: () => (codeSyncEngine ? codeSyncEngine.getTagReleaseStatus() : {}),
    retryTagCodeSync: () => codeSyncEngine?.retrySync?.(),
    stageSlotEnv, applySlotEnv,
    updateSlotEnv: (slot, { pgProviderNodeId = "", env = {}, apply = false } = {}) => {
      const res = stageSlotEnv(slot, { pgProviderNodeId, env });
      return apply ? applySlotEnv(slot) : res;
    },
    deleteClusterSlotEnv: (cid) => offlineSlotEnvByCluster.delete(cid),
    getMeshStatus: () => (clusterMesh ? clusterMesh.getStatus() : null),
    publishLocalAgentPresence: (tag, items, opts = {}) => clusterMesh?.publishLocalAgentPresence?.({ tag, items, ...opts }) ?? false,
    acquireWriteLease: (opts) => clusterMesh?.acquireWriteLease?.(opts) ?? Promise.reject(new Error("Cluster mesh is not active")),
    renewWriteLease: (opts) => clusterMesh?.renewWriteLease?.(opts) ?? Promise.resolve({ ok: false, error: "Cluster mesh is not active" }),
    releaseWriteLease: (opts) => clusterMesh?.releaseWriteLease?.(opts) ?? false,
    getRemoteAgentPresence: () => clusterMesh?.getPeerOpsSnapshot?.()?.remoteAgentPresence || {},
    getSlotEnvProjection: (activeClusterId, meshStatus) => {
      const activeMeshSlotEnv = meshStatus && meshStatus.clusterId === activeClusterId ? meshStatus.slotEnvConfig : null;
      const offlineEntry = activeClusterId ? offlineSlotEnvByCluster.get(activeClusterId) : null;
      return activeMeshSlotEnv || offlineEntry?.config || null;
    },
    getCodeSyncProjection: () => {
      const snap = pendingCodeSyncSnapshot || codeSyncEngine?.getSnapshot?.() || null;
      return {
        tagCodeState: snap?.tagCodeState || (codeSyncEngine ? codeSyncEngine.getTagCodeState() : {}),
        tagReleaseStatus: snap?.tagReleaseStatus || (codeSyncEngine ? codeSyncEngine.getTagReleaseStatus() : {}),
        dirtyOpenCountByTag: snap?.dirtyOpenCountByTag ? { ...snap.dirtyOpenCountByTag } : {},
        dirtyOpenCount: Number(snap?.dirtyOpenCount) || 0,
      };
    },
    hasCodeSyncEngine: () => codeSyncEngine !== null,
    resetMeshAndCache: () => {
      destroyCodeSyncEngine();
      clusterMesh = null;
      clusterMeshScopeKey = "";
      offlineSlotEnvByCluster.clear();
    },
  };
}
