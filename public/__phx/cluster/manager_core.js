// ============================================================================
// phx.page Post-Quantum Cluster Manager Core (Lifecycle & State Projection)
// ============================================================================
// Orchestrates cluster CRUD, encrypted vault controls, state projection,
// QR rendering via ../../qr_svg.js, and composition of the orthogonal cluster
// control-plane modules under ./__phx/cluster/.

import {
  CLUSTER_ID_RE, VALID_NODE_ROLES, VALID_VARIANTS, normalizeViewerAccessMode,
  base64UrlToBytes, parseClusterSubdomainBaseHost,
} from "./core/jcs_and_ids.js";
import { buildClusterShareUrl } from "./core/urls.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { generateClusterRoot, generateNodeIdentity, computeClusterViewerKnockHash } from "./crypto_identity.js";
import {
  signNodeCertificate, signRoutingPolicy, signRevocationList, signViewerKeyPolicy,
} from "./crypto_sign.js";
import { getDefaultClusterStore } from "./vault_store.js";
import { readRuntimeConfig } from "../shared/signal_url.js";
import { renderQrSvg } from "../../qr_svg.js";
import { createNodeLockController } from "./node_lock.js";
import {
  createCertRenewer, CONTROL_CERT_TTL_MS, CONTROL_CERT_RENEW_WINDOW_MS,
  CERT_RENEW_RETRY_BACKOFF_MS, CERT_UPDATE_ACK_TIMEOUT_MS,
  CERT_NOT_BEFORE_BACKDATE_MS, DEFAULT_MEMBER_CERT_DAYS,
} from "./cert_renewer.js";
import {
  createSignalTransport, CLUSTER_PING_INTERVAL_MS,
  CLUSTER_CONNECT_TIMEOUT_MS, CLUSTER_RECONNECT_DELAYS_MS,
} from "./signal_transport.js";
import {
  createPolicyController, canRoleServeWeb, defaultAllowedPortsForRole,
  validateLabelOrFallback, pickAutoEnrollmentVariant, pickAutoEnrollmentLabel,
} from "./policy_controller.js";
import { createEnrollmentController } from "./enrollment_controller.js";
import { createEnrollmentJoiner, DEFAULT_ENROLL_ACK_TIMEOUT_MS } from "./enrollment_joiner.js";
import { createManualCsrHandlers } from "./manual_csr.js";
import { createManagerAdapters } from "./manager_adapters.js";
import { createPgHaController } from "./pg_ha_controller.js";
import { selectPoolWriteCoordinator } from "./write_lease_sync.js";

const DEFAULT_VAULT_STATUS = Object.freeze({ mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false, vaultProbeState: "unknown" });

function defaultSignalUrl() {
  const cfg = readRuntimeConfig();
  if (typeof cfg.signalUrl === "string" && cfg.signalUrl.trim()) return cfg.signalUrl.trim();
  if (typeof window !== "undefined" && window.location) return `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}/__signal`;
  return "ws://localhost:8080/__signal";
}

function defaultShareOrigin() {
  const cfg = readRuntimeConfig();
  if (typeof cfg.shareOrigin === "string" && cfg.shareOrigin.trim()) return cfg.shareOrigin.trim().replace(/\/+$/, "");
  return typeof window !== "undefined" && window.location?.origin ? window.location.origin.replace(/\/+$/, "") : "https://live.phx.page";
}

const defaultIdeOrigin = () => (typeof window !== "undefined" && window.location?.origin ? window.location.origin.replace(/\/+$/, "") : "https://phx.page");
const makeKnownNodeEntry = (nodeId, label, role, variant, expiresAt) => ({ nodeId, label, role, variant, expiresAt });
const pickNodeIdentity = (id) => ({ nodeId: id.nodeId, nodePubKeyB64: id.nodePubKeyB64, nodeSecretKeyB64: id.nodeSecretKeyB64 });

export function renderClusterQrSvg(
  text,
  {
    size = 184, fg = "#09090b", bg = "#ffffff", quietZone = 4, ecLevel = undefined,
    doc = typeof document !== "undefined" ? document : null, ariaLabel = "Cluster QR code",
  } = {}
) {
  if (!doc || typeof doc.createElementNS !== "function") return null;
  const px = Number.isFinite(size) && size > 0 ? Math.round(size) : 184;
  const svg = renderQrSvg(text, {
    size: px, fg, bg, quietZone, ...(ecLevel !== undefined ? { ecLevel } : {}), doc,
  });
  svg.setAttribute("aria-label", ariaLabel);
  return svg;
}

export function createClusterManagerCore({
  signalUrl = null, shareOrigin = null, clusterShareBaseHost = null, ideOrigin = null,
  store = null, createP2pHost = null, createClusterMesh = null, createCodeSyncEngine = null,
  WebSocketImpl = null, RTCPeerConnectionImpl = null, locksImpl = null,
  onStateChange = null, onEnrollmentApprovalRequest = null, onClusterPgChange = null,
  onSlotEnvChange = null, onProtocolMismatch = null, onFreezeBeforeCutover = null, onStatusLog = null, doc = null, useSubdomain = false,
  approvalMode = "open", deferBeamBootstrap = false,
  controlCertTtlMs = CONTROL_CERT_TTL_MS, controlCertRenewWindowMs = CONTROL_CERT_RENEW_WINDOW_MS,
  certRenewRetryDelayMs = CERT_RENEW_RETRY_BACKOFF_MS, certUpdateAckTimeoutMs = CERT_UPDATE_ACK_TIMEOUT_MS,
  now = null, pingIntervalMs = CLUSTER_PING_INTERVAL_MS, connectTimeoutMs = CLUSTER_CONNECT_TIMEOUT_MS,
  reconnectDelaysMs = CLUSTER_RECONNECT_DELAYS_MS, enrollAckTimeoutMs = DEFAULT_ENROLL_ACK_TIMEOUT_MS,
} = {}) {
  const vault = store || getDefaultClusterStore();
  const currentTimeMs = () => (typeof now === "function" ? now() : Date.now());
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;

  const resolvedSignalUrl = () => signalUrl || defaultSignalUrl();
  const resolvedShareOrigin = () => (shareOrigin || defaultShareOrigin()).replace(/\/+$/, "");
  const resolvedClusterShareBaseHost = () =>
    parseClusterSubdomainBaseHost(
      clusterShareBaseHost !== null && clusterShareBaseHost !== undefined
        ? clusterShareBaseHost
        : readRuntimeConfig().clusterShareBaseHost
    ) || "";
  const resolvedIdeOrigin = () => (ideOrigin || defaultIdeOrigin()).replace(/\/+$/, "");
  const resolvedDoc = () => doc || (typeof document !== "undefined" ? document : null);

  function formatClusterShareUrl(clusterId, viewerKey, { variant = null, useSubdomain: subOpt, accessMode = null } = {}) {
    const includeKey = normalizeViewerAccessMode(accessMode ?? currentApprovalMode, "approval") === "secret";
    const baseHost = resolvedClusterShareBaseHost();
    const origin = baseHost && subOpt !== false ? `https://${baseHost}` : resolvedShareOrigin();
    return buildClusterShareUrl(origin, clusterId, viewerKey, {
      useSubdomain: baseHost && subOpt !== false ? true : Boolean(subOpt ?? useSubdomain),
      variant: variant || null, includeKey,
    });
  }

  // Sync projection of durable records from `vault` (refreshed on every store write)
  let cachedClusters = [], activeClusterId = null, activeNodeId = null;
  let currentApprovalMode = normalizeViewerAccessMode(approvalMode, "open");
  const joinedLocalMemberIds = new Set(), startedHostNodeIds = new Set();
  let signalTransport = null, adapters = null, certRenewer = null, policyCtrl = null, enrollCtrl = null, dbHa = null;

  const log = (msg) => { try { onStatusLog?.(msg); } catch {} };
  const isEphemeralCluster = (clusterId = activeClusterId) =>
    Boolean(clusterId && vault.isEphemeralCluster?.(clusterId));
  const getActiveRecordCached = () =>
    activeClusterId ? cachedClusters.find((c) => c.clusterId === activeClusterId) || null : null;
  const refreshClustersCache = async () => (cachedClusters = await vault.listClusters());
  const getVaultStatus = () =>
    typeof vault.getVaultStatus === "function" ? vault.getVaultStatus() : { ...DEFAULT_VAULT_STATUS };

  function summarizeCluster(rec) {
    if (!rec) return null;
    const certPayload = rec.nodeCert?.payload || null;
    const role = certPayload?.role || (rec.isController ? "control" : "web");
    const recMode = rec.clusterId === activeClusterId
      ? currentApprovalMode
      : normalizeViewerAccessMode(rec.viewerKeyPolicy?.payload?.accessMode || rec.approvalMode, "secret");
    let shareUrl = null;
    if (canRoleServeWeb(role) && rec.viewerKey) {
      try { shareUrl = formatClusterShareUrl(rec.clusterId, rec.viewerKey, { accessMode: recMode }); } catch {}
    }
    return {
      clusterId: rec.clusterId, name: rec.name, isController: Boolean(rec.isController && rec.rootKeypair),
      isEphemeral: isEphemeralCluster(rec.clusterId), boundProjectSlug: rec.boundProjectSlug || null,
      approvalMode: normalizeViewerAccessMode(rec.viewerKeyPolicy?.payload?.accessMode || rec.approvalMode, null),
      rootPubHash: rec.rootKeypair?.rootPubHash || null, viewerKey: rec.viewerKey || null,
      viewerKeyEpoch: rec.viewerKeyEpoch || rec.viewerKeyPolicy?.payload?.keyEpoch || (rec.viewerKey ? 1 : 0),
      shareUrl, nodeId: rec.nodeIdentity?.nodeId || null, role, variant: certPayload?.variant || "blue",
      label: certPayload?.label || "node", certExpiresAt: certPayload?.expiresAt || null,
      routingPolicy: rec.routingPolicy || null, revocationEpoch: rec.revocationList?.payload?.epoch || 0,
      revokedNodeIds: Array.isArray(rec.revocationList?.payload?.revokedNodeIds)
        ? [...rec.revocationList.payload.revokedNodeIds] : [],
      knownNodes: rec.knownNodes ? { ...rec.knownNodes } : {},
      createdAt: rec.createdAt, updatedAt: rec.updatedAt,
    };
  }

  function getState() {
    const activeRec = getActiveRecordCached();
    const activeSummary = summarizeCluster(activeRec);
    const meshStatus = adapters.getMeshStatus();
    const hostSnap = adapters.readP2pHostSnapshot();
    const codeSyncProj = adapters.getCodeSyncProjection();
    const vaultStatus = getVaultStatus();
    const connectionState = signalTransport.getConnectionState();
    const serveWeb = signalTransport.getServeWeb();
    const liveNodes = signalTransport.getLiveNodes();
    const isEphemeral = isEphemeralCluster(activeClusterId);
    const isPinnedPermanent = Boolean(
      activeRec && !isEphemeral && vaultStatus.mode === "encrypted_idb" && !vaultStatus.locked
    );
    const shareState =
      (connectionState === "connected" && serveWeb) || hostSnap.viewerCount > 0 ? "live"
        : connectionState === "connecting" ? "starting"
          : connectionState === "error" && hostSnap.viewerCount === 0 ? "error" : "off";
    const liveViewerSum = liveNodes.reduce((acc, n) => acc + (Number(n?.viewerCount) || 0), 0);

    const joinedAsLocalMember = Boolean(activeNodeId && joinedLocalMemberIds.has(activeNodeId));
    const startedAsClusterHost = Boolean(activeNodeId && startedHostNodeIds.has(activeNodeId));
    return {
      clusters: cachedClusters.map(summarizeCluster),
      activeClusterId,
      activeCluster: activeSummary ? { ...activeSummary, joinedAsLocalMember, startedAsClusterHost } : null,
      joinedAsLocalMember,
      startedAsClusterHost,
      canControlCluster: Boolean(activeSummary?.isController || adapters.hasOnlineControlPeer()),
      connectionState, shareState,
      signalingOffline: Boolean(connectionState === "error" && hostSnap.viewerCount > 0),
      isEphemeral, isPinnedPermanent, lastError: signalTransport.getLastError(),
      serveWeb, draining: signalTransport.getLocalDraining(), approvalMode: currentApprovalMode,
      activePeers: adapters.getActivePeers(), pendingPeers: adapters.getPendingPeers(),
      localViewerCount: hostSnap.viewerCount, clusterViewerCount: Math.max(liveViewerSum, hostSnap.viewerCount),
      nodes: liveNodes.map((n) => ({ ...n })),
      routingPolicy: activeRec?.routingPolicy || null,
      revocationEpoch: activeSummary?.revocationEpoch || 0,
      revokedNodeIds: activeSummary?.revokedNodeIds || [],
      activeInvite: enrollCtrl.getFirstActiveInviteSummary(),
      pendingEnrollments: adapters.getMergedPendingEnrollments(enrollCtrl.getPendingApprovalsList()),
      mesh: meshStatus,
      slotEnvConfig: adapters.getSlotEnvProjection(activeClusterId, meshStatus),
      appliedEnvEpoch: meshStatus?.appliedEnvEpoch ?? 0,
      localStale: Boolean(meshStatus?.localStale),
      tagCodeState: codeSyncProj.tagCodeState, tagReleaseStatus: codeSyncProj.tagReleaseStatus,
      dirtyOpenCountByTag: codeSyncProj.dirtyOpenCountByTag, dirtyOpenCount: codeSyncProj.dirtyOpenCount,
      dbHa: dbHa ? dbHa.getSnapshot() : null,
      vaultStatus,
    };
  }

  const emitState = () => { try { onStateChange?.(getState()); } catch {} };

  async function refreshCacheFromStore() {
    cachedClusters = await vault.listClusters();
    const storedActive = await vault.getActiveClusterId();
    if (activeClusterId && isEphemeralCluster(activeClusterId) && cachedClusters.some((c) => c.clusterId === activeClusterId)) {
      // Preserve active ephemeral cluster in memory without persisting activeClusterId to IDB
    } else if (storedActive && cachedClusters.some((c) => c.clusterId === storedActive)) {
      activeClusterId = storedActive;
    } else if (cachedClusters.length > 0) {
      const firstPermanent = cachedClusters.find((c) => !isEphemeralCluster(c.clusterId));
      activeClusterId = (firstPermanent || cachedClusters[0]).clusterId;
      if (!isEphemeralCluster(activeClusterId)) await vault.setActiveClusterId(activeClusterId);
    } else {
      activeClusterId = null;
    }
    if (signalTransport.getConnectionState() === "offline") {
      activeNodeId = getActiveRecordCached()?.nodeIdentity?.nodeId || null;
    }
    emitState();
    return getState();
  }

  function getClusterShareUrl(clusterId = activeClusterId, { variant = null, useSubdomain: subOpt, accessMode = null } = {}) {
    const rec = cachedClusters.find((c) => c.clusterId === clusterId);
    if (!rec) throw new Error("Cluster not found");
    if (!rec.viewerKey) throw new Error("This node does not hold a viewer share key");
    const effectiveMode = accessMode ?? (clusterId === activeClusterId ? currentApprovalMode : (rec.viewerKeyPolicy?.payload?.accessMode || rec.approvalMode || "secret"));
    return formatClusterShareUrl(rec.clusterId, rec.viewerKey, { useSubdomain: subOpt, variant: variant || null, accessMode: effectiveMode });
  }

  const shared = {
    vault, WsCtor, PcCtor, currentTimeMs, resolvedSignalUrl, resolvedIdeOrigin, resolvedDoc,
    getActiveClusterId: () => activeClusterId, setActiveClusterId: (cid) => { activeClusterId = cid; },
    getActiveNodeId: () => activeNodeId, setActiveNodeId: (nid) => { activeNodeId = nid; },
    getApprovalMode: () => currentApprovalMode, setApprovalModeLocal: (m) => { currentApprovalMode = m; },
    getCachedClusters: () => cachedClusters, getActiveRecordCached, refreshClustersCache, refreshCacheFromStore,
    formatClusterShareUrl, getClusterShareUrl, getState, emitState, log,
    getConnectionState: () => signalTransport.getConnectionState(),
    getSessionGen: () => signalTransport.getSessionGen(),
    isIntentionalDisconnect: () => signalTransport.isIntentionalDisconnect(),
    isClusterWsOpen: () => signalTransport.isWsOpen(),
    sendClusterWs: (o) => signalTransport.sendClusterWs(o),
    forceReconnectSocket: () => signalTransport.forceReconnectSocket(),
    getServeWeb: () => signalTransport.getServeWeb(), setServeWeb: (v) => signalTransport.setServeWeb(v),
    getLocalDraining: () => signalTransport.getLocalDraining(), setLocalDraining: (v) => signalTransport.setLocalDraining(v),
    getLiveNodes: () => signalTransport.getLiveNodes(), setLiveNodes: (n) => signalTransport.setLiveNodes(n),
    connectCluster: (cid, opts) => signalTransport.connectCluster(cid, opts),
    requireControllerRecord: (cid) => policyCtrl.requireControllerRecord(cid),
    ensureControllerCryptoState: (r, opts) => certRenewer.ensureControllerCryptoState(r, opts),
    isEphemeralCluster,
  };

  const nodeLock = createNodeLockController({ locksImpl, vault });
  certRenewer = createCertRenewer({
    ...shared, controlCertTtlMs, controlCertRenewWindowMs, certRenewRetryDelayMs, certUpdateAckTimeoutMs,
    updateMeshLocalCert: (cert) => adapters.updateMeshLocalCert(cert),
  });
  adapters = createManagerAdapters({
    ...shared, createP2pHost, createClusterMesh, createCodeSyncEngine, deferBeamBootstrap,
    onLastViewerLeft: () => signalTransport.handleLastViewerLeft(), onClusterPgChange, onSlotEnvChange, onProtocolMismatch,
    onRemoteApprovalMode: (mode) => setApprovalMode(mode, { broadcast: false }),
    onRemoteEnrollDecision: ({ enrollId, action }) => {
      const op = action === "approve"
        ? enrollCtrl.approvePendingEnrollment(enrollId)
        : enrollCtrl.rejectPendingEnrollment(enrollId, "Rejected by cluster node");
      void Promise.resolve(op).catch((err) => log(`[cluster] Remote enroll ${action} failed (${err?.message || err})`));
    },
    onRemoteAdminCmd: async ({ fromRole = "", cmd, args = {} }) => {
      if (cmd === "setBlueGreen") return await policyCtrl.setBlueGreen(args.variant);
      if (cmd === "setAbWeights") return await policyCtrl.setAbWeights(args);
      if (cmd === "setManualPin") return await policyCtrl.setManualPin(args.nodeId);
      if (cmd === "setSticky") return await policyCtrl.setSticky(args.sticky);
      if (cmd === "assignNodeSlot") return await policyCtrl.assignNodeSlot(args.nodeId, args.slot);
      if (cmd === "triggerRerouteViewers") return policyCtrl.triggerRerouteViewers();
      if (cmd === "setViewerAccessMode") return await policyCtrl.setViewerAccessMode(args.mode);
      if (cmd === "syncTagFrom") return await adapters.syncTagFrom(args.targetTag, args.sourceTag);
      if (cmd === "save_pool") {
        const fanOut = getActiveRecordCached()?.nodeCert?.payload?.role === "control" && fromRole !== "control" && args.localOnly !== true;
        return await (fanOut ? adapters.savePoolDirtyFiles(args.targetTag) : adapters.handleLocalSavePool(args.targetTag));
      }
      throw new Error("Unsupported cluster command");
    },
  });
  policyCtrl = createPolicyController({
    ...shared,
    syncLocalSlotToMesh: (rec, pol) => adapters.syncLocalSlotToMesh(rec, pol),
    onRoutingPolicyUpdated: (pol) => adapters.handleRoutingPolicyUpdate(pol),
    onRevocationUpdated: (revList) => adapters.updateMeshRevocations(revList),
    onViewerKeyRotated: (key, opts) => adapters.updateClusterSecret(key, opts),
    onViewerAccessPolicyApplied: (mode) => setApprovalMode(mode, { broadcast: false }),
    onViewerKeyStale: () => adapters.disconnectAllPeers("Cluster viewer key rotated"),
  });
  dbHa = createPgHaController({
    getVm: adapters.getVm, getMesh: adapters.getClusterMesh, sendSignal: (m) => signalTransport.sendClusterWs(m),
    getActiveRecord: getActiveRecordCached, getLiveNodes: () => signalTransport.getLiveNodes(),
    onRouteChange: (info) => onClusterPgChange?.(info), onStateChange: () => emitState(),
    onFreezeBeforeCutover, nowWall: currentTimeMs, log,
  });
  signalTransport = createSignalTransport({
    ...shared, pingIntervalMs, connectTimeoutMs, reconnectDelaysMs, nodeLock, certRenewer, adapters, policyCtrl,
    onDbSignalEvent: (ev) => dbHa.handleSignalEvent(ev),
  });
  enrollCtrl = createEnrollmentController({
    ...shared, renderQrSvg: renderClusterQrSvg, connectTimeoutMs, enrollAckTimeoutMs, onEnrollmentApprovalRequest,
    onPendingApprovalsChange: (list) => adapters.publishLocalEnrollApprovals(list),
  });
  const enrollJoiner = createEnrollmentJoiner({
    ...shared,
    onEnrolledJoin: (nid) => { joinedLocalMemberIds.add(nid); adapters.setLocalPgProvider({ active: false }); },
  });
  const manualCsr = createManualCsrHandlers(shared);

  async function init() {
    if (typeof vault.hasEncryptedVault === "function") await vault.hasEncryptedVault().catch(() => false);
    return await refreshCacheFromStore();
  }

  async function selectCluster(clusterId) {
    const rec = await vault.getCluster(clusterId);
    if (!rec) throw new Error("Cluster not found in vault");
    if (activeClusterId && activeClusterId !== clusterId && signalTransport.getConnectionState() !== "offline") {
      signalTransport.disconnectCluster();
    }
    signalTransport.setLiveNodes([]);
    signalTransport.setLocalDraining(false);
    activeClusterId = clusterId;
    activeNodeId = rec.nodeIdentity?.nodeId || null;
    if (!isEphemeralCluster(clusterId)) await vault.setActiveClusterId(clusterId);
    await refreshCacheFromStore();
    return summarizeCluster(rec);
  }

  function setApprovalMode(mode, { broadcast = true } = {}) {
    currentApprovalMode = normalizeViewerAccessMode(mode, "approval");
    adapters.setP2pApprovalMode(currentApprovalMode);
    const activeRec = getActiveRecordCached();
    if (activeRec?.viewerKey) {
      try {
        adapters.updateClusterSecret(activeRec.viewerKey, {
          shareUrl: formatClusterShareUrl(activeRec.clusterId, activeRec.viewerKey, { accessMode: currentApprovalMode }),
          closeExisting: false,
        });
      } catch {}
    }
    if (broadcast) {
      adapters.publishApprovalMode(currentApprovalMode);
      if (activeClusterId && activeRec) {
        void runOrRelay("setViewerAccessMode", { mode: currentApprovalMode }, () =>
          policyCtrl.setViewerAccessMode(currentApprovalMode, { clusterId: activeClusterId })
        ).catch(() => {});
      }
    }
    emitState();
    return currentApprovalMode;
  }

  async function approvePendingEnrollment(enrollId, overrides = {}) {
    if (enrollCtrl.hasPendingApproval(enrollId)) return await enrollCtrl.approvePendingEnrollment(enrollId, overrides);
    const inviterId = adapters.findRemoteEnrollInviter(enrollId);
    if (inviterId && adapters.sendEnrollDecision(inviterId, enrollId, "approve")) return { enrollId, relayedTo: inviterId };
    throw new Error("No pending enrollment approval found for this invite");
  }

  async function rejectPendingEnrollment(enrollId, reason = "Rejected by cluster controller") {
    if (enrollCtrl.hasPendingApproval(enrollId)) return await enrollCtrl.rejectPendingEnrollment(enrollId, reason);
    const inviterId = adapters.findRemoteEnrollInviter(enrollId);
    return Boolean(inviterId && adapters.sendEnrollDecision(inviterId, enrollId, "reject"));
  }

  const runVaultMutation = async (method, args, msg, { disconnectNonEphem = false } = {}) => {
    if (typeof vault[method] !== "function") throw new Error("Encrypted vault operation is not supported by this store");
    if (disconnectNonEphem && !isEphemeralCluster(activeClusterId) && signalTransport.getConnectionState() !== "offline") {
      signalTransport.disconnectCluster();
    }
    const status = await vault[method](...args);
    await refreshCacheFromStore();
    log(msg);
    return status;
  };
  const unlockEncryptedVault = (p, o = {}) => runVaultMutation("unlockEncryptedVault", [p, o], "[cluster] Unlocked encrypted IndexedDB cluster vault");
  const resetEncryptedVault = (p, o = {}) => runVaultMutation("resetEncryptedVault", [p, o], "[cluster] Replaced encrypted IndexedDB cluster vault", { disconnectNonEphem: true });
  const clearEncryptedVault = () => runVaultMutation("clearEncryptedVault", [], "[cluster] Cleared encrypted IndexedDB cluster vault", { disconnectNonEphem: true });

  async function lockEncryptedVault() {
    signalTransport.disconnectCluster();
    adapters.resetMeshAndCache();
    enrollCtrl.cancelAllInvites();
    const status = typeof vault.lockEncryptedVault === "function" ? await vault.lockEncryptedVault() : null;
    await refreshCacheFromStore();
    log("[cluster] Locked cluster vault and cleared in-memory keys");
    return status;
  }

  async function hasEncryptedVault() {
    if (typeof vault.hasEncryptedVault !== "function") return false;
    const res = await vault.hasEncryptedVault();
    emitState();
    return res;
  }

  async function createCluster({
    name = "My Cluster", variant = "blue", label = "node-1", ephemeral = false, boundProjectSlug = null, approvalMode: initialAccessMode = undefined,
  } = {}) {
    if (initialAccessMode !== undefined) currentApprovalMode = normalizeViewerAccessMode(initialAccessMode, currentApprovalMode);
    const resolvedVariant = VALID_VARIANTS.includes(variant) ? variant : "blue";
    const resolvedLabel = validateLabelOrFallback(label, "node-1");
    const tsNow = currentTimeMs();
    const root = generateClusterRoot(tsNow);
    const rootPubBytes = base64UrlToBytes(root.rootPubKeyB64);
    const rootSecBytes = base64UrlToBytes(root.rootSecretKeyB64);
    const nodeIdentity = generateNodeIdentity(tsNow);
    // Backdate notBefore by 5 min to tolerate clock skew across devices
    const nodeCert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId, nodePubKeyBytes: base64UrlToBytes(nodeIdentity.nodePubKeyB64),
      label: resolvedLabel, role: "control", variant: resolvedVariant, meshIp: "10.42.0.1",
      allowedPorts: defaultAllowedPortsForRole("control"), issuedAt: tsNow,
      notBefore: tsNow - CERT_NOT_BEFORE_BACKDATE_MS, expiresAt: tsNow + certRenewer.resolvedControlCertTtlMs,
      revocationEpoch: 1,
    });
    const initialBgVariant = resolvedVariant === "green" ? "green" : "blue";
    const routingPolicy = signRoutingPolicy(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId, policyEpoch: 1, mode: "blue-green", activeVariant: initialBgVariant,
      weights: initialBgVariant === "green" ? { blue: 0, green: 100 } : { blue: 100, green: 0 },
      sticky: true, pinnedNodeId: null, updatedAt: tsNow,
    });
    const revocationList = signRevocationList(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId, epoch: 1, revokedNodeIds: [], updatedAt: tsNow,
    });
    const viewerKeyPolicy = signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId, keyEpoch: 1,
      viewerKnockHash: computeClusterViewerKnockHash(root.clusterId, root.viewerKey),
      accessMode: currentApprovalMode, updatedAt: tsNow,
    });
    const isEphem = Boolean(ephemeral);
    const saved = await vault.saveCluster(
      {
        clusterId: root.clusterId,
        name: validateLabelOrFallback(name, `Cluster ${root.clusterId.slice(0, 8)}`),
        isController: true,
        rootKeypair: {
          rootPubKeyB64: root.rootPubKeyB64, rootSecretKeyB64: root.rootSecretKeyB64, rootPubHash: root.rootPubHash,
        },
        boundProjectSlug: ephemeral ? null : boundProjectSlug || null,
        approvalMode: currentApprovalMode, viewerKey: root.viewerKey, viewerKeyEpoch: 1, viewerKeyPolicy,
        nodeIdentity: pickNodeIdentity(nodeIdentity), nodeCert, routingPolicy, revocationList,
        knownNodes: {
          [nodeIdentity.nodeId]: makeKnownNodeEntry(
            nodeIdentity.nodeId, resolvedLabel, "control", resolvedVariant, nodeCert.payload.expiresAt
          ),
        },
        createdAt: tsNow, updatedAt: tsNow,
      },
      { pinTab: false, ephemeral: isEphem }
    );
    if (!isEphem) await vault.setActiveClusterId(saved.clusterId);
    activeClusterId = saved.clusterId;
    activeNodeId = saved.nodeIdentity.nodeId;
    startedHostNodeIds.add(activeNodeId);
    await refreshCacheFromStore();
    log(`[cluster] Created cluster ${saved.name} (${saved.clusterId})`);
    return saved;
  }

  async function promoteClusterToPermanent(clusterId = activeClusterId, nameOrOpts = {}, maybeOpts = {}) {
    if (typeof vault.promoteClusterToPermanent !== "function") {
      throw new Error("Promoting temporary clusters is not supported by this store");
    }
    if (!clusterId) throw new Error("Select or create a cluster first");
    const promoted = await vault.promoteClusterToPermanent(clusterId, nameOrOpts, maybeOpts);
    activeClusterId = promoted.clusterId;
    if (signalTransport.getConnectionState() === "connected" && signalTransport.isWsOpen()) {
      signalTransport.sendClusterWs({
        type: "cluster-node-state",
        draining: signalTransport.getLocalDraining(),
        serveWeb: signalTransport.getServeWeb(),
        viewerKeyEpoch: promoted.viewerKeyEpoch || 0,
        ephemeral: false,
      });
    }
    await refreshCacheFromStore();
    log(`[cluster] Saved cluster ${promoted.name} (${promoted.clusterId}) to permanent vault`);
    return promoted;
  }

  async function deleteCluster(clusterId = activeClusterId) {
    if (!clusterId) return false;
    if (activeClusterId === clusterId && signalTransport.getConnectionState() !== "offline") {
      signalTransport.disconnectCluster();
    }
    enrollCtrl.cancelInvitesForCluster(clusterId);
    adapters.deleteClusterSlotEnv(clusterId);
    await vault.deleteCluster(clusterId);
    await refreshCacheFromStore();
    log(`[cluster] Deleted cluster ${clusterId} from vault`);
    return true;
  }

  async function importClusterBackup(blobText, passphrase, opts = {}) {
    const res = await vault.importClusterBackup(blobText, passphrase, opts);
    await refreshCacheFromStore();
    log(`[cluster] Restored ${res.count} cluster(s) from encrypted backup`);
    return res;
  }

  async function joinLocalClusterAsMember(
    clusterId = activeClusterId,
    {
      role = "web", variant = undefined, label = undefined,
      validDays = DEFAULT_MEMBER_CERT_DAYS, autoConnect = true, approvalMode: memberApprovalMode = undefined,
    } = {}
  ) {
    if (!clusterId || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Select a permanent cluster before adding another tab");
    }
    if (isEphemeralCluster(clusterId)) throw new Error("Save this cluster as permanent before adding another tab");
    if (!VALID_NODE_ROLES.includes(role)) throw new Error("Invalid local node role");
    const rootRec = typeof vault.getClusterRoot === "function" ? await vault.getClusterRoot(clusterId) : null;
    if (!rootRec?.rootKeypair) throw new Error("Unlocked cluster root key is required to add a local tab");

    const tsNow = currentTimeMs();
    const autoCtx = { activeClusterId, liveNodes: signalTransport.getLiveNodes() };
    const resolvedVariant =
      variant !== undefined && variant !== null && variant !== ""
        ? variant : pickAutoEnrollmentVariant(role, rootRec, autoCtx);
    if (!VALID_VARIANTS.includes(resolvedVariant)) throw new Error("Invalid member variant");
    const cleanLabel = validateLabelOrFallback(label, pickAutoEnrollmentLabel(role, rootRec, autoCtx));
    const boundedDays =
      Number.isFinite(validDays) && validDays >= 1 && validDays <= 365 ? Math.floor(validDays) : DEFAULT_MEMBER_CERT_DAYS;

    const nodeIdentity = generateNodeIdentity(tsNow);
    const isCtrlTab = role === "control";
    const webAllowed = canRoleServeWeb(role);
    const revEpoch = Number.isSafeInteger(rootRec.revocationList?.payload?.epoch) ? rootRec.revocationList.payload.epoch : 1;
    const certTtlMs = isCtrlTab ? certRenewer.resolvedControlCertTtlMs : boundedDays * 24 * 60 * 60 * 1000;
    const cert = signNodeCertificate(
      base64UrlToBytes(rootRec.rootKeypair.rootSecretKeyB64),
      base64UrlToBytes(rootRec.rootKeypair.rootPubKeyB64),
      {
        clusterId, nodePubKeyBytes: base64UrlToBytes(nodeIdentity.nodePubKeyB64),
        label: cleanLabel, role, variant: resolvedVariant, allowedPorts: defaultAllowedPortsForRole(role),
        issuedAt: tsNow, notBefore: tsNow - CERT_NOT_BEFORE_BACKDATE_MS,
        expiresAt: tsNow + certTtlMs, revocationEpoch: revEpoch,
      }
    );

    await vault.saveCluster(
      {
        clusterId, name: rootRec.name || `Cluster ${clusterId.slice(0, 8)}`,
        isController: isCtrlTab, rootKeypair: isCtrlTab ? rootRec.rootKeypair : null,
        viewerKey: webAllowed ? rootRec.viewerKey : null,
        viewerKeyEpoch: webAllowed ? rootRec.viewerKeyEpoch || rootRec.viewerKeyPolicy?.payload?.keyEpoch || 1 : 0,
        viewerKeyPolicy: webAllowed ? rootRec.viewerKeyPolicy || null : null,
        nodeIdentity: pickNodeIdentity(nodeIdentity), nodeCert: cert,
        routingPolicy: rootRec.routingPolicy || null, revocationList: rootRec.revocationList || null,
        knownNodes: {
          ...(rootRec.knownNodes || {}),
          [nodeIdentity.nodeId]: makeKnownNodeEntry(nodeIdentity.nodeId, cleanLabel, role, resolvedVariant, cert.payload.expiresAt),
        },
        createdAt: tsNow, updatedAt: tsNow,
      },
      { pinTab: false }
    );
    joinedLocalMemberIds.add(nodeIdentity.nodeId);
    adapters.setLocalPgProvider({ active: false });
    await refreshCacheFromStore();
    log(`[cluster] Created local member node ${nodeIdentity.nodeId} (${cleanLabel}) for cluster ${clusterId}`);

    if (autoConnect) {
      await signalTransport.connectCluster(clusterId, {
        serveWeb: webAllowed, nodeId: nodeIdentity.nodeId,
        ...(memberApprovalMode !== undefined ? { approvalMode: memberApprovalMode } : {}),
      });
    }
    return { clusterId, nodeId: nodeIdentity.nodeId, cert, role, variant: resolvedVariant, label: cleanLabel };
  }

  const runOrRelay = (cmd, args, localFn) =>
    getActiveRecordCached()?.isController ? localFn() : adapters.sendAdminCmd(cmd, args);
  const destroy = () => { signalTransport.disconnectCluster(); adapters.resetMeshAndCache(); enrollCtrl.cancelAllInvites(); };
  const publishLocalAgentPresence = (items, opts = {}) => {
    const st = getState(), ac = st.activeCluster;
    if (!ac || st.connectionState !== "connected" || ac.role === "db") return adapters.publishLocalAgentPresence("", [], { targetPeerIds: [], force: Boolean(opts?.force) });
    const localTag = String(getEffectiveNodeVariant({ nodeId: ac.nodeId, variant: ac.variant || "blue" }, st.routingPolicy) || "").toLowerCase();
    if (!localTag) return adapters.publishLocalAgentPresence("", [], { targetPeerIds: [], force: Boolean(opts?.force) });
    const targetPeerIds = (st.nodes || []).filter((n) => n && n.nodeId && n.nodeId !== ac.nodeId && n.role !== "db" && n.online !== false && String(getEffectiveNodeVariant({ nodeId: n.nodeId, variant: n.variant || "blue" }, st.routingPolicy) || "").toLowerCase() === localTag).map((n) => n.nodeId);
    return adapters.publishLocalAgentPresence(localTag, items, { targetPeerIds, force: Boolean(opts?.force) });
  };
  const acquirePoolWriteLease = async ({ paths, waitTimeoutMs = 15_000, signal = null } = {}) => {
    const ms = adapters.getMeshStatus?.(), info = selectPoolWriteCoordinator(getState(), ms);
    if (!info.needed && !(ms?.active && info.tag && info.coordinatorNodeId)) return { coordinated: false, localLeased: false, ...info };
    const lease = await adapters.acquireWriteLease({ coordinatorNodeId: info.coordinatorNodeId, tag: info.tag, paths, waitTimeoutMs, signal });
    return { coordinated: Boolean(info.needed), localLeased: true, ...info, ...lease };
  };
  const renewPoolWriteLease = (lease) => (lease?.leaseId ? adapters.renewWriteLease(lease) : Promise.resolve({ ok: true }));
  const releasePoolWriteLease = (lease, commitInfo = {}) => (lease?.leaseId ? adapters.releaseWriteLease({ ...lease, ...commitInfo }) : false);

  return {
    init, getState, selectCluster, createCluster, promoteClusterToPermanent, isEphemeralCluster,
    setApprovalMode, joinLocalClusterAsMember, deleteCluster, importClusterBackup, getClusterShareUrl,
    exportClusterBackup: (idOrAll, pass, opts = {}) => vault.exportClusterBackup(idOrAll, pass, opts),
    unlockEncryptedVault, resetEncryptedVault, clearEncryptedVault, lockEncryptedVault, hasEncryptedVault, getVaultStatus, destroy,
    setVm: (vm) => { adapters.setVm(vm); dbHa.handleVmChanged(vm); },
    dbHa,
    notifyGuestBeamRestarted: adapters.notifyGuestBeamRestarted,
    notifyCodeSyncVmReady: adapters.notifyCodeSyncVmReady, setLocalPgProvider: adapters.setLocalPgProvider,
    setCodeSyncVmAdapter: adapters.setCodeSyncVmAdapter, notifyViewersReload: adapters.notifyViewersReload,
    syncTagFrom: (targetTag, sourceTag) => runOrRelay("syncTagFrom", { targetTag, sourceTag }, () => adapters.syncTagFrom(targetTag, sourceTag)),
    savePoolDirtyFiles: (targetTag) => runOrRelay("save_pool", { targetTag }, () => adapters.savePoolDirtyFiles(targetTag)),
    openCrdtBuffer: adapters.openCrdtBuffer, closeCrdtBuffer: adapters.closeCrdtBuffer,
    renameCrdtBuffer: adapters.renameCrdtBuffer, checkpointCrdtSave: adapters.checkpointCrdtSave,
    getOpenCrdtBuffer: adapters.getOpenCrdtBuffer, getDirtyOpenCount: adapters.getDirtyOpenCount,
    getCodeSyncEngine: adapters.getCodeSyncEngine, notifyLocalCodeChange: adapters.notifyLocalCodeChange,
    refreshCodeSyncManifest: adapters.refreshCodeSyncManifest, flushLocalCodeSync: adapters.flushLocalCodeSync,
    getTagCodeState: adapters.getTagCodeState, getTagReleaseStatus: adapters.getTagReleaseStatus,
    retryTagCodeSync: adapters.retryTagCodeSync, stageSlotEnv: adapters.stageSlotEnv,
    applySlotEnv: adapters.applySlotEnv, updateSlotEnv: adapters.updateSlotEnv,
    admitPeer: adapters.admitPeer, denyPeer: adapters.denyPeer, admitAllPending: adapters.admitAllPending,
    kickPeer: adapters.kickPeer, getActivePeers: adapters.getActivePeers, getPendingPeers: adapters.getPendingPeers,
    publishLocalAgentPresence, getRemoteAgentPresence: adapters.getRemoteAgentPresence,
    acquirePoolWriteLease, renewPoolWriteLease, releasePoolWriteLease,
    selectPoolWriteCoordinator: () => selectPoolWriteCoordinator(getState(), adapters.getMeshStatus?.()),
    connectCluster: signalTransport.connectCluster, disconnectCluster: signalTransport.disconnectCluster,
    stopSharing: signalTransport.stopSharing, resumeSignaling: signalTransport.resumeSignaling,
    acquireFirstAvailableNodeLock: nodeLock.acquireFirstAvailableNodeLock, releaseNodeLock: nodeLock.releaseActiveNodeLock,
    setBlueGreen: (variant, opts) => runOrRelay("setBlueGreen", { variant }, () => policyCtrl.setBlueGreen(variant, opts)),
    setAbWeights: (w, opts) => runOrRelay("setAbWeights", w, () => policyCtrl.setAbWeights(w, opts)),
    setManualPin: (nodeId, opts) => runOrRelay("setManualPin", { nodeId }, () => policyCtrl.setManualPin(nodeId, opts)),
    setSticky: (sticky, opts) => runOrRelay("setSticky", { sticky }, () => policyCtrl.setSticky(sticky, opts)),
    assignNodeSlot: (nodeId, slot, opts) => runOrRelay("assignNodeSlot", { nodeId, slot }, () => policyCtrl.assignNodeSlot(nodeId, slot, opts)),
    triggerRerouteViewers: () => runOrRelay("triggerRerouteViewers", {}, () => policyCtrl.triggerRerouteViewers()),
    revokeNode: policyCtrl.revokeNode, toggleDrain: policyCtrl.toggleDrain, rotateViewerKey: policyCtrl.rotateViewerKey,
    startEnrollmentInvite: enrollCtrl.startEnrollmentInvite, approvePendingEnrollment, rejectPendingEnrollment,
    cancelEnrollmentInvite: enrollCtrl.cancelEnrollmentInvite, joinViaEnrollmentUrl: enrollJoiner.joinViaEnrollmentUrl,
    generateManualCsr: manualCsr.generateManualCsr, signManualCsr: manualCsr.signManualCsr, importManualCert: manualCsr.importManualCert,
  };
}

export { createClusterManagerCore as createClusterManager };
