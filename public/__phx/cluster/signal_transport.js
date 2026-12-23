// ============================================================================
// phx.page Cluster Signaling WebSocket Transport & Lifecycle
// ============================================================================
// Manages cluster signaling WS authentication (ML-DSA-87 challenge/response),
// keepalive pings, reconnect backoff, non-destructive `resumeSignaling`,
// topology sync, and graceful 1-node / multi-node `stopSharing`.

import { NODE_ID_RE, base64UrlToBytes, normalizeViewerAccessMode } from "./core/jcs_and_ids.js";
import { HA_PROTO_VERSION } from "./core/db_charter.js";
import { computeClusterViewerKnockHash } from "./crypto_identity.js";
import { signChallenge, signViewerHostAuth } from "./crypto_sign.js";
import { DEFAULT_ICE_SERVERS, mergeIceServers } from "../../p2p_protocol.js";
import { buildSignalWsUrl } from "../shared/signal_url.js";
import { canRoleServeWeb, localViewerKeyMatchesPolicy } from "./policy_controller.js";

export const CLUSTER_PING_INTERVAL_MS = 25_000;
export const CLUSTER_CONNECT_TIMEOUT_MS = 15_000;
export const CLUSTER_RECONNECT_DELAYS_MS = Object.freeze([1000, 2000, 4000, 8000]);

const FATAL_SIGNAL_ERROR_CODES = new Set([
  "node_replaced", "node_revoked", "cert_expired", "cert_invalid", "auth_failed", "forbidden",
]);

export function buildWsUrl(baseUrl, params = {}) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) throw new Error("Signaling URL is required");
  const validated = new URL(buildSignalWsUrl(baseUrl.trim(), {}));
  validated.search = "";
  for (const [k, v] of Object.entries(params || {})) {
    if (v !== undefined && v !== null && v !== "") validated.searchParams.set(k, String(v));
  }
  return validated.toString();
}

export function createSignalTransport(ctx) {
  const {
    vault, WsCtor, resolvedSignalUrl, currentTimeMs,
    pingIntervalMs = CLUSTER_PING_INTERVAL_MS,
    connectTimeoutMs = CLUSTER_CONNECT_TIMEOUT_MS,
    reconnectDelaysMs = CLUSTER_RECONNECT_DELAYS_MS,
    nodeLock, certRenewer, adapters, policyCtrl, onDbSignalEvent = null,
    getActiveClusterId, setActiveClusterId, getActiveNodeId, setActiveNodeId,
    getApprovalMode, setApprovalModeLocal, getCachedClusters, getActiveRecordCached,
    refreshCacheFromStore, formatClusterShareUrl, getState, emitState, log,
  } = ctx;

  let connectionState = "offline"; // "offline" | "connecting" | "connected" | "error"
  let lastError = null;
  let serveWebFlag = true;
  let localDraining = false;
  let liveNodes = [];
  let activeIceServers = DEFAULT_ICE_SERVERS;

  let clusterWs = null;
  let clusterPingTimer = null;
  let clusterConnectTimer = null;
  let clusterReconnectTimer = null;
  let clusterReconnectAttempt = 0;
  let clusterMissedPongs = 0;
  let clusterSessionGen = 0;
  let clusterConnectAttemptSeq = 0;
  let intentionalDisconnect = false;
  let pendingConnectReject = null;
  let activeOpenSocketFn = null;
  let pendingResumeWaiters = [];
  let stopSharingInFlight = null;

  const isWsOpen = () => Boolean(clusterWs && clusterWs.readyState === 1);

  function sendClusterWs(obj) {
    if (!isWsOpen()) return false;
    try { clusterWs.send(JSON.stringify(obj)); return true; } catch { return false; }
  }

  function sendNodeState(draining, serveWeb, viewerKeyEpoch) {
    sendClusterWs({
      type: "cluster-node-state",
      draining: Boolean(draining),
      serveWeb: Boolean(serveWeb),
      viewerKeyEpoch: viewerKeyEpoch || 0,
    });
  }

  function clearClusterTimers({ keepCertRenew = false } = {}) {
    if (clusterPingTimer) { clearInterval(clusterPingTimer); clusterPingTimer = null; }
    if (clusterConnectTimer) { clearTimeout(clusterConnectTimer); clusterConnectTimer = null; }
    if (clusterReconnectTimer) { clearTimeout(clusterReconnectTimer); clusterReconnectTimer = null; }
    certRenewer.clearPendingCertUpdate();
    if (!keepCertRenew) certRenewer.clearCertRenewTimer();
  }

  function detachActiveWs(ws) {
    if (clusterWs !== ws) return;
    if (clusterPingTimer) { clearInterval(clusterPingTimer); clusterPingTimer = null; }
    certRenewer.clearPendingCertUpdate();
    clusterWs = null;
  }

  function flushResumeWaiters({ ok = false, state = null, error = null } = {}) {
    if (pendingResumeWaiters.length === 0) return;
    const err = ok ? null : (error instanceof Error ? error : new Error(String(error || "Signaling resume failed")));
    for (const w of pendingResumeWaiters.splice(0)) {
      try { if (ok) w.resolve(state); else w.reject(err); } catch {}
    }
  }

  function failInitialConnect(errMsg, finishReject) {
    nodeLock.releaseActiveNodeLock();
    activeOpenSocketFn = null;
    connectionState = "error";
    lastError = errMsg;
    emitState();
    const err = new Error(errMsg);
    flushResumeWaiters({ ok: false, error: err });
    finishReject(err);
  }

  function forceReconnectSocket() {
    if (typeof activeOpenSocketFn !== "function") return false;
    activeOpenSocketFn(true, { forceReplaceOpenWs: true });
    return true;
  }

  function handleLastViewerLeft() {
    if (
      connectionState === "error" &&
      adapters.getLocalViewerCount() === 0 &&
      (nodeLock.hasHeldLock() || activeOpenSocketFn || certRenewer.hasActiveTimers() || adapters.hasCodeSyncEngine())
    ) {
      clearClusterTimers();
      nodeLock.releaseActiveNodeLock();
      activeOpenSocketFn = null;
      adapters.stopRuntime();
    }
  }

  function disconnectCluster({ keepError = false, preserveLockForClusterId = null } = {}) {
    intentionalDisconnect = true;
    clusterSessionGen++;
    clusterConnectAttemptSeq++;
    stopSharingInFlight = null;
    clearClusterTimers();
    certRenewer.resetSession();
    clusterReconnectAttempt = 0;
    activeOpenSocketFn = null;

    const cancelPending = pendingConnectReject;
    pendingConnectReject = null;

    if (!keepError && isWsOpen()) onDbSignalEvent?.({ type: "unload_release" });
    const ws = clusterWs;
    clusterWs = null;
    if (ws) { try { ws.close(1000, "Node disconnected"); } catch {} }

    const keepCurrentLock = Boolean(
      preserveLockForClusterId && nodeLock.isHoldingLockFor(preserveLockForClusterId)
    );
    if (!keepCurrentLock) nodeLock.releaseActiveNodeLock();

    adapters.stopRuntime();
    onDbSignalEvent?.({ type: "leave" });
    liveNodes = [];
    localDraining = false;
    connectionState = keepError ? "error" : "offline";
    if (!keepError) lastError = null;
    emitState();

    const cancelErr = new Error(lastError || "Cluster connection cancelled");
    flushResumeWaiters({ ok: false, error: cancelErr });
    if (typeof cancelPending === "function") cancelPending(cancelErr);
  }

  function stopSharing({ sync = false } = {}) {
    if (connectionState === "offline" && adapters.getLocalViewerCount() === 0) {
      nodeLock.releaseActiveNodeLock();
      return Promise.resolve({ mode: "offline", remainingNodes: 0 });
    }
    const activeNid = getActiveNodeId();
    const otherNodes = liveNodes.filter((n) => n && typeof n.nodeId === "string" && n.nodeId !== activeNid);
    const otherWebNodes = otherNodes.filter(
      (n) => n.serveWeb !== false && canRoleServeWeb(n.role || "web") && !n.draining
    );

    if (sync) {
      // Synchronous teardown path for pagehide unload and bfcache freeze
      intentionalDisconnect = true;
      if (isWsOpen()) onDbSignalEvent?.({ type: "unload_release" });
      if (otherNodes.length >= 1 && otherWebNodes.length > 0) {
        sendNodeState(false, false, getActiveRecordCached()?.viewerKeyEpoch);
        adapters.stopP2pHostWithByeSync("reroute", { denyPendingReason: "reroute" });
        sendClusterWs({ type: "cluster-node-stop" });
      } else {
        sendClusterWs({ type: "cluster-node-stop" });
        adapters.stopP2pHostWithByeSync("host-stopped");
      }
      disconnectCluster();
      return Promise.resolve({
        mode: "disconnected", remainingNodes: otherNodes.length, remainingWebNodes: otherWebNodes.length,
      });
    }

    if (stopSharingInFlight) return stopSharingInFlight;

    const op = (async () => {
      const stopGen = clusterSessionGen;
      // At 2+ live nodes, stop web serving from this tab while keeping mesh, code sync, and Postgres alive
      if (connectionState === "connected" && otherNodes.length >= 1) {
        serveWebFlag = false;
        localDraining = false;
        sendNodeState(false, false, getActiveRecordCached()?.viewerKeyEpoch);
        const hasOtherWeb = otherWebNodes.length > 0;
        await adapters.stopP2pHostWithBye(hasOtherWeb ? "reroute" : "host-stopped", {
          denyPendingReason: hasOtherWeb ? "reroute" : "declined",
        });
        if (stopGen === clusterSessionGen && !serveWebFlag) {
          adapters.clearFallbackHostSnapshot();
          emitState();
          log("[cluster] Stopped serving web traffic from this tab while staying connected to cluster mesh");
        }
        return { mode: "serving_stopped", remainingNodes: otherNodes.length, remainingWebNodes: otherWebNodes.length };
      }

      // 1-node stop marks intentionalDisconnect first to prevent reconnect flash during BYE drain
      intentionalDisconnect = true;
      if (isWsOpen()) onDbSignalEvent?.({ type: "unload_release" });
      sendClusterWs({ type: "cluster-node-stop" });
      await adapters.stopP2pHostWithBye("host-stopped");
      if (stopGen === clusterSessionGen) disconnectCluster();
      return { mode: "disconnected", remainingNodes: 0 };
    })().finally(() => {
      if (stopSharingInFlight === op) stopSharingInFlight = null;
    });
    stopSharingInFlight = op;
    return op;
  }

  async function applySignedTopologyUpdates(clusterId, msg, isStale) {
    // Verify & persist ONLY signed policy/revocation objects (NEVER trust unsigned msg.revocationEpoch!)
    if (msg.routingPolicy) {
      await policyCtrl.applyIncomingPolicyIfNewer(clusterId, msg.routingPolicy);
      if (isStale()) return false;
      const curForSlot = getCachedClusters().find((c) => c.clusterId === clusterId);
      if (curForSlot) adapters.syncLocalSlotToMesh(curForSlot, curForSlot.routingPolicy);
    }
    if (msg.revocationList) {
      const verifiedRevList = await policyCtrl.applyIncomingRevocationIfNewer(clusterId, msg.revocationList);
      if (isStale()) return false;
      if (verifiedRevList) adapters.updateMeshRevocations(verifiedRevList);
    }
    if (msg.viewerKeyPolicy) {
      await policyCtrl.applyIncomingViewerKeyPolicyIfNewer(clusterId, msg.viewerKeyPolicy);
      if (isStale()) return false;
    }
    await policyCtrl.refreshKnownNodesFromTopology(clusterId, liveNodes);
    return !isStale();
  }

  function buildNodeAuthFrame(clusterId, latestRec, nonce) {
    const ts = currentTimeMs();
    const challengeSigB64 = signChallenge(base64UrlToBytes(latestRec.nodeIdentity.nodeSecretKeyB64), {
      purpose: "signal-node-auth", clusterId, nodeId: latestRec.nodeIdentity.nodeId, nonce, ts,
    });
    const nodeRole = latestRec.nodeCert?.payload?.role || "web";
    const keyMatchesPolicy = localViewerKeyMatchesPolicy(clusterId, latestRec.viewerKey, latestRec.viewerKeyPolicy);
    const effectiveServeWeb = serveWebFlag && canRoleServeWeb(nodeRole) && keyMatchesPolicy;
    const heldKeyEpoch =
      Number.isSafeInteger(latestRec.viewerKeyEpoch) && latestRec.viewerKeyEpoch >= 1
        ? latestRec.viewerKeyEpoch : (latestRec.viewerKey ? 1 : 0);
    const authFrame = {
      type: "cluster-node-auth",
      cert: latestRec.nodeCert,
      challengeSigB64,
      ts,
      serveWeb: effectiveServeWeb,
      haProtoVersion: HA_PROTO_VERSION,
      ephemeral: Boolean(vault.isEphemeralCluster?.(clusterId)),
      ...(effectiveServeWeb ? { viewerKeyEpoch: heldKeyEpoch } : {}),
    };
    if (nodeRole === "control") {
      if (latestRec.viewerKey) authFrame.viewerKnockHash = computeClusterViewerKnockHash(clusterId, latestRec.viewerKey);
      if (latestRec.viewerKeyPolicy) authFrame.viewerKeyPolicy = latestRec.viewerKeyPolicy;
      if (latestRec.routingPolicy) authFrame.routingPolicy = latestRec.routingPolicy;
      if (latestRec.revocationList) authFrame.revocationList = latestRec.revocationList;
    }
    return authFrame;
  }

  async function tryResumeWebServingInPlace(clusterId, explicitNodeId) {
    if (
      connectionState !== "connected" || getActiveClusterId() !== clusterId ||
      serveWebFlag || (explicitNodeId && explicitNodeId !== getActiveNodeId())
    ) return null;
    const activeRec = (await vault.getCluster(clusterId, { nodeId: getActiveNodeId() })) || getActiveRecordCached();
    const role = activeRec?.nodeCert?.payload?.role || "web";
    const keyMatches = activeRec && localViewerKeyMatchesPolicy(clusterId, activeRec.viewerKey, activeRec.viewerKeyPolicy);
    if (connectionState !== "connected" || getActiveClusterId() !== clusterId || !canRoleServeWeb(role) || !keyMatches) {
      return null;
    }
    serveWebFlag = true;
    stopSharingInFlight = null;
    const resumeSecB64 = activeRec.nodeIdentity?.nodeSecretKeyB64;
    const resumeSigner = activeRec.nodeCert && typeof resumeSecB64 === "string" && resumeSecB64
      ? { nodeCert: activeRec.nodeCert, signHostAuth: (p) => signViewerHostAuth(base64UrlToBytes(resumeSecB64), p) }
      : null;
    adapters.startP2pHostClusterMode({
      clusterId, secret: activeRec.viewerKey, clusterHostSigner: resumeSigner,
      iceServers: activeIceServers,
      shareUrl: formatClusterShareUrl(clusterId, activeRec.viewerKey, { accessMode: getApprovalMode() }),
      approvalMode: getApprovalMode(),
      sendSignal: (peerId, payload) => sendClusterWs({ type: "signal", target: peerId, payload }),
    });
    sendNodeState(localDraining, true, activeRec.viewerKeyEpoch);
    emitState();
    return getState();
  }

  async function resumeSignaling(clusterId = getActiveClusterId()) {
    if (!clusterId) throw new Error("Select or create a cluster first");
    if (getActiveClusterId() !== clusterId || !activeOpenSocketFn || intentionalDisconnect) {
      return await connectCluster(clusterId, { serveWeb: serveWebFlag, approvalMode: getApprovalMode() });
    }
    if (connectionState === "connected" && isWsOpen()) return getState();
    if (connectionState === "connecting") {
      return await new Promise((resolve, reject) => pendingResumeWaiters.push({ resolve, reject }));
    }
    clusterReconnectAttempt = 0;
    lastError = null;
    connectionState = "connecting";
    emitState();
    return await new Promise((resolve, reject) => {
      pendingResumeWaiters.push({ resolve, reject });
      activeOpenSocketFn(true, { forceReplaceOpenWs: true, fromResumeSignaling: true });
    });
  }

  async function handleReadyMessage(msg, { clusterId, myGen, isStale, getRecord, sentAuthCertExpiresAt, finishResolve }) {
    if (clusterConnectTimer) { clearTimeout(clusterConnectTimer); clusterConnectTimer = null; }
    clusterReconnectAttempt = 0;
    clusterMissedPongs = 0;
    connectionState = "connected";
    lastError = null;
    if (msg.iceServers) activeIceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
    if (Array.isArray(msg.nodes)) liveNodes = msg.nodes;

    // Start/re-bind P2pHost & ClusterMesh SYNCHRONOUSLY before ANY await so early
    // peer-joined and node-to-node WebRTC offers are NEVER dropped.
    const activeNid = getActiveNodeId();
    const record = getRecord();
    const cachedRec =
      getCachedClusters().find((c) => c.clusterId === clusterId && c.nodeIdentity?.nodeId === activeNid) || record;
    certRenewer.recordServerConfirmedExpiresAt(
      sentAuthCertExpiresAt || cachedRec?.nodeCert?.payload?.expiresAt || 0
    );
    const nodeRole = cachedRec?.nodeCert?.payload?.role || "web";
    const readyKeyMatches = localViewerKeyMatchesPolicy(
      clusterId, cachedRec?.viewerKey, msg.viewerKeyPolicy || cachedRec?.viewerKeyPolicy || null
    );
    const readyCanServeWeb = serveWebFlag && canRoleServeWeb(nodeRole) && readyKeyMatches;
    if (!readyKeyMatches && canRoleServeWeb(nodeRole) && cachedRec?.viewerKey) serveWebFlag = false;

    const readyAccessMode = normalizeViewerAccessMode(
      msg.viewerKeyPolicy?.payload?.accessMode || cachedRec?.viewerKeyPolicy?.payload?.accessMode || getApprovalMode(),
      getApprovalMode()
    );
    if (msg.viewerKeyPolicy?.payload?.accessMode) setApprovalModeLocal(readyAccessMode);
    adapters.bindLiveRuntimeOnReady({
      record: cachedRec, clusterId, iceServers: activeIceServers, liveNodes, readyCanServeWeb,
      shareUrl: readyCanServeWeb ? formatClusterShareUrl(clusterId, cachedRec.viewerKey, { accessMode: readyAccessMode }) : null,
      approvalMode: readyAccessMode,
      sendSignal: (peerId, payload) => sendClusterWs({ type: "signal", target: peerId, payload }),
    });
    if (localDraining || !readyCanServeWeb) sendNodeState(localDraining, readyCanServeWeb, cachedRec?.viewerKeyEpoch);
    if (!(await applySignedTopologyUpdates(clusterId, msg, isStale))) return;
    onDbSignalEvent?.({ type: "ready", clusterId, record: cachedRec, dbCharter: msg.dbCharter || null, dbLease: msg.dbLease || null, serverNow: msg.serverNow });
    certRenewer.scheduleControllerCertRenewal(cachedRec, myGen);
    emitState();
    log(`[cluster] Node ${record.nodeIdentity.nodeId} connected to cluster ${clusterId}`);
    const finalState = getState();
    flushResumeWaiters({ ok: true, state: finalState });
    finishResolve(finalState);
  }

  function startKeepalivePing(ws, isStale, onSocketClosed) {
    if (clusterPingTimer) clearInterval(clusterPingTimer);
    if (!Number.isFinite(pingIntervalMs) || pingIntervalMs <= 0) return;
    clusterMissedPongs = 0;
    clusterPingTimer = setInterval(() => {
      if (isStale() || ws.readyState !== 1) { clearInterval(clusterPingTimer); clusterPingTimer = null; return; }
      if (clusterMissedPongs >= 2) {
        clearInterval(clusterPingTimer);
        clusterPingTimer = null;
        try { ws.close(4000, "Ping timeout"); } catch {}
        onSocketClosed();
        return;
      }
      clusterMissedPongs += 1;
      sendClusterWs({ type: "ping" });
    }, pingIntervalMs);
    clusterPingTimer.unref?.();
  }

  async function connectCluster(
    clusterId = getActiveClusterId(),
    { serveWeb = true, approvalMode: nextApprovalMode = undefined, nodeId: explicitNodeId = null } = {}
  ) {
    if (!clusterId) throw new Error("Select or create a cluster first");
    if (nextApprovalMode !== undefined) setApprovalModeLocal(normalizeViewerAccessMode(nextApprovalMode, "open"));
    if (serveWeb === true) {
      const resumed = await tryResumeWebServingInPlace(clusterId, explicitNodeId);
      if (resumed) return resumed;
    }

    const preservePreProbedLock =
      connectionState === "offline" && nodeLock.isHoldingLockFor(clusterId, explicitNodeId);
    disconnectCluster({ preserveLockForClusterId: preservePreProbedLock ? clusterId : null });
    const myAttemptSeq = ++clusterConnectAttemptSeq;
    const isAttemptCancelled = () => myAttemptSeq !== clusterConnectAttemptSeq;
    const throwIfCancelled = () => {
      if (!isAttemptCancelled()) return;
      nodeLock.releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    };

    const lockAcquisition = await nodeLock.resolveAndAcquireNodeForConnect(clusterId, {
      explicitNodeId, isCancelled: isAttemptCancelled,
    });
    if (!lockAcquisition.acquired || !lockAcquisition.record) {
      const msg = "This node is already connected in another tab";
      connectionState = "error";
      lastError = msg;
      emitState();
      throw new Error(msg);
    }

    let record = await certRenewer.ensureControllerCryptoState(lockAcquisition.record, { pinTab: false });
    throwIfCancelled();
    if (!vault.isEphemeralCluster?.(clusterId)) {
      await vault.setActiveClusterId(clusterId);
      throwIfCancelled();
    }
    setActiveClusterId(clusterId);
    setActiveNodeId(record.nodeIdentity.nodeId);
    intentionalDisconnect = false;
    const myGen = ++clusterSessionGen;
    const role = record.nodeCert?.payload?.role || "web";
    serveWebFlag = Boolean(serveWeb) && canRoleServeWeb(role) && Boolean(record.viewerKey);
    localDraining = false;
    connectionState = "connecting";
    lastError = null;
    await refreshCacheFromStore();
    throwIfCancelled();

    const wsUrl = buildWsUrl(resolvedSignalUrl(), { cluster: clusterId, role: "node" });
    return await new Promise((resolve, reject) => {
      let settled = false;
      const finishResolve = (val) => {
        if (settled) return;
        settled = true;
        if (pendingConnectReject === finishReject) pendingConnectReject = null;
        resolve(val);
      };
      const finishReject = (err) => {
        if (settled) return;
        settled = true;
        if (pendingConnectReject === finishReject) pendingConnectReject = null;
        reject(err instanceof Error ? err : new Error(String(err)));
      };
      pendingConnectReject = finishReject;

      const openSocket = (isReconnect = false, { forceReplaceOpenWs = false } = {}) => {
        if (myGen !== clusterSessionGen || intentionalDisconnect) return;
        clearClusterTimers({ keepCertRenew: true });
        if (forceReplaceOpenWs && clusterWs) {
          clusterWs._phxSuperseded = true;
          try { clusterWs.close(1000, "Signaling reconnected"); } catch {}
        }
        let ready = false;
        let closeHandled = false;
        let sentAuthCertExpiresAt = 0;
        const ws = new WsCtor(wsUrl);
        clusterWs = ws;
        const isStale = () => myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect;

        const onSocketClosed = () => {
          if (closeHandled || ws._phxSuperseded) return;
          closeHandled = true;
          if (clusterConnectTimer) { clearTimeout(clusterConnectTimer); clusterConnectTimer = null; }
          detachActiveWs(ws);
          onDbSignalEvent?.({ type: "disconnected" });
          if (myGen !== clusterSessionGen || intentionalDisconnect) return;
          if (!isReconnect && !ready && !settled) {
            failInitialConnect(lastError || "Cluster signaling closed before node authenticated", finishReject);
            return;
          }
          const delays = Array.isArray(reconnectDelaysMs) ? reconnectDelaysMs : CLUSTER_RECONNECT_DELAYS_MS;
          if (clusterReconnectAttempt < delays.length) {
            const delayMs = delays[clusterReconnectAttempt++];
            connectionState = "connecting";
            emitState();
            clusterReconnectTimer = setTimeout(() => {
              clusterReconnectTimer = null;
              if (myGen === clusterSessionGen && !intentionalDisconnect) openSocket(true);
            }, delayMs);
            clusterReconnectTimer.unref?.();
            return;
          }
          // When localViewerCount > 0 keep Web Lock, P2pHost, and live viewers running while signaling is offline
          if (adapters.getLocalViewerCount() === 0) {
            clearClusterTimers();
            nodeLock.releaseActiveNodeLock();
            activeOpenSocketFn = null;
            adapters.stopRuntime();
          }
          connectionState = "error";
          lastError = "Lost connection to cluster signaling";
          emitState();
          flushResumeWaiters({ ok: false, error: new Error(lastError) });
        };

        clusterConnectTimer = setTimeout(() => {
          clusterConnectTimer = null;
          if (myGen !== clusterSessionGen || ready || closeHandled || ws._phxSuperseded) return;
          if (!isReconnect && !settled) {
            closeHandled = true;
            detachActiveWs(ws);
            try { ws.close(); } catch {}
            failInitialConnect("Timed out connecting to cluster signaling", finishReject);
          } else {
            try { ws.close(); } catch {}
            onSocketClosed();
          }
        }, connectTimeoutMs);
        if (isReconnect) clusterConnectTimer.unref?.();

        ws.onopen = () => {
          if (isStale()) { try { ws.close(); } catch {} return; }
          startKeepalivePing(ws, isStale, onSocketClosed);
        };

        ws.onmessage = async (ev) => {
          if (isStale()) return;
          let msg;
          try { msg = JSON.parse(String(ev.data)); } catch { return; }
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "pong") { clusterMissedPongs = 0; return; }

          if (msg.type === "cluster-challenge") {
            if (msg.clusterId !== clusterId || typeof msg.nonce !== "string") {
              lastError = "Invalid cluster authentication challenge";
              try { ws.close(1008, "Invalid challenge"); } catch {}
              return;
            }
            try {
              let latestRec = (await vault.getCluster(clusterId, { nodeId: getActiveNodeId() })) || record;
              latestRec = await certRenewer.ensureControllerCryptoState(latestRec, { pinTab: false });
              record = latestRec;
              sentAuthCertExpiresAt = latestRec.nodeCert?.payload?.expiresAt || 0;
              sendClusterWs(buildNodeAuthFrame(clusterId, latestRec, msg.nonce));
            } catch (err) {
              lastError = err?.message || "Failed to sign cluster challenge";
              try { ws.close(1008, "Challenge signing failed"); } catch {}
            }
            return;
          }
          if (msg.type === "cluster-node-ready") {
            ready = true;
            await handleReadyMessage(msg, {
              clusterId, myGen, isStale, getRecord: () => record, sentAuthCertExpiresAt, finishResolve,
            });
            return;
          }
          if (msg.type === "cluster-topology") {
            if (Array.isArray(msg.nodes)) liveNodes = msg.nodes;
            if (!(await applySignedTopologyUpdates(clusterId, msg, isStale))) return;
            adapters.syncMeshTopology(liveNodes, activeIceServers);
            onDbSignalEvent?.({ type: "msg", msg });
            emitState();
            return;
          }
          if (typeof msg.type === "string" && msg.type.startsWith("cluster-db-")) {
            onDbSignalEvent?.({ type: "msg", msg });
            return;
          }
          if (msg.type === "cluster-node-cert-updated") { certRenewer.handleCertUpdated(msg, myGen); return; }
          if (msg.type === "peer-joined" && typeof msg.peerId === "string") {
            if (serveWebFlag) adapters.handleClusterPeerJoined(msg.peerId, { iceServers: msg.iceServers || activeIceServers });
            return;
          }
          if (msg.type === "peer-left" && typeof msg.peerId === "string") {
            adapters.handleClusterPeerLeft(msg.peerId);
            return;
          }
          if (msg.type === "signal" && typeof msg.from === "string") {
            if (NODE_ID_RE.test(msg.from)) adapters.handleNodeSignal(msg.from, msg.payload);
            else adapters.handleClusterSignal(msg.from, msg.payload);
            return;
          }
          if (msg.type === "error") {
            const code = String(msg.code || "");
            const errMsg = String(msg.message || code || "Cluster signaling error");
            lastError = errMsg;
            log(`[cluster] Signaling error (${errMsg})`);
            if (certRenewer.handleCertUpdateError(code, myGen)) { emitState(); return; }
            if (FATAL_SIGNAL_ERROR_CODES.has(code)) {
              disconnectCluster({ keepError: true });
              finishReject(new Error(errMsg));
            } else {
              emitState();
            }
          }
        };

        ws.onerror = () => {
          if (myGen !== clusterSessionGen || ws._phxSuperseded) return;
          if (!ready && !isReconnect && !settled) lastError = "Failed to connect to cluster signaling";
        };
        ws.onclose = onSocketClosed;
      };

      activeOpenSocketFn = openSocket;
      openSocket(false);
    });
  }

  return {
    getConnectionState: () => connectionState,
    getLastError: () => lastError,
    getServeWeb: () => serveWebFlag,
    setServeWeb: (v) => { serveWebFlag = Boolean(v); },
    getLocalDraining: () => localDraining,
    setLocalDraining: (v) => { localDraining = Boolean(v); },
    getLiveNodes: () => liveNodes,
    setLiveNodes: (nodes) => { liveNodes = Array.isArray(nodes) ? nodes : []; },
    getSessionGen: () => clusterSessionGen,
    isIntentionalDisconnect: () => intentionalDisconnect,
    isWsOpen, sendClusterWs, forceReconnectSocket, handleLastViewerLeft,
    connectCluster, disconnectCluster, stopSharing, resumeSignaling,
  };
}
