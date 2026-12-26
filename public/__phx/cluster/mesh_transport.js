// ============================================================================
// phx.page Cluster Mesh Transport Orchestrator (createClusterMesh)
// ============================================================================
// Wires per-peer PQC links (MLKEM1024-P384 + ML-DSA-87 + AES-256-GCM), bulk
// replication channels, guest BEAM bootstrap, AF_VSOCK relay streams, shared
// PostgreSQL 17 tunneling, DB HA frame dispatch, staged slot-env, and code sync.

import { CLUSTER_ID_RE, NODE_ID_RE, SHA512_HEX_RE, base64UrlToBytes } from "./core/jcs_and_ids.js";
import {
  CODE_SYNC_ROLES,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_CRDT,
  TAG_CODE_PORT,
} from "./code_sync_constants.js";
import {
  MESH_CONNECT_TIMEOUT_MS,
  MESH_HANDSHAKE_TIMEOUT_MS,
  MESH_MSG_BEAM_READY,
  MESH_MSG_NODE_ENV_STATE,
  MESH_MSG_PG_ANNOUNCE,
  MESH_MSG_SLOT_ENV,
  MESH_MSG_GUEST_ACCESS,
  MESH_MSG_ADMIN_ACK,
  MESH_MSG_AGENT_PRESENCE,
  MESH_MSG_WRITE_LEASE_REQ,
  MESH_MSG_WRITE_LEASE_ACK,
  MESH_RECONNECT_DELAYS_MS,
  TAG_CODE_BULK_TYPES,
  VALID_MESH_ROLES,
  decodeMeshFrame,
  erlNodeFullName,
} from "./mesh_codec.js";
import { createBeamBootstrapController, createLightTidewaveEval } from "./beam_bootstrap.js";
import { enqueueEncryptedMeshFrame, enqueueTagCodeBulkFrame, sendMeshControlFrame } from "./mesh_dc_framer.js";
import { createMeshBulkManager } from "./mesh_bulk_channel.js";
import { createMeshDbDispatcher, isDbMeshMsgType } from "./mesh_db_dispatch.js";
import { createMeshRelayBridge } from "./mesh_relay_bridge.js";
import { createPeerLinkManager } from "./mesh_peer_link.js";
import { createPgTunnelController } from "./pg_tunnel.js";
import { createSlotEnvSyncController } from "./slot_env_sync.js";
import { createPeerOpsSyncController } from "./peer_ops_sync.js";
import { createWriteLeaseSyncController } from "./write_lease_sync.js";

export function createClusterMesh({
  getVm = null,
  evalElixir = null,
  tidewaveEval = null,
  tidewaveEndpoint = "/__vm/4000/tidewave/mcp",
  fetchImpl = null,
  RTCPeerConnectionImpl = null,
  sendNodeSignal = null,
  onMeshStateChange = null,
  onClusterPgChange = null,
  onSlotEnvChange = null,
  onRemoteApprovalMode = null,
  onRemoteGuestDecision = null,
  onRemoteEnrollDecision = null,
  onRemoteAdminCmd = null,
  getWriteLeaseContext = null,
  onStatusLog = null,
  onPeerPqcReady = null,
  onPeerDisconnected = null,
  signSlotEnvEpoch = null,
  verifySlotEnvEpoch = null,
  handshakeTimeoutMs = MESH_HANDSHAKE_TIMEOUT_MS,
  connectTimeoutMs = MESH_CONNECT_TIMEOUT_MS,
  reconnectDelaysMs = MESH_RECONNECT_DELAYS_MS,
  slotEnvWaitMs = 1500,
  deferBeamBootstrap = false,
  now = null,
} = {}) {
  const hasCustomEval = Boolean(tidewaveEval || evalElixir);
  const resolvedTidewaveEval = tidewaveEval
    ? tidewaveEval
    : evalElixir
      ? { evalElixir, reset() {} }
      : createLightTidewaveEval({ endpoint: tidewaveEndpoint, fetchImpl });

  const currentTimeMs = () => (typeof now === "function" ? now() : Date.now());

  let active = false;
  let meshGen = 0;
  let startGen = 0;
  let clusterId = null;
  let myNodeId = null;
  let myRole = "web";
  let myCert = null;
  let myNodeSecretKeyBytes = null;
  let expectedRootPubHash = "";
  let revocationListEpoch = 0;
  let revokedNodeIds = new Set();
  let iceServers = [];
  let knownTopologyPeerIds = new Set();
  let knownTopologyPeerRoles = new Map();

  let tagCodeFrameHandler = null;
  let peerPqcReadyHandler = onPeerPqcReady;
  let peerDisconnectedHandler = onPeerDisconnected;
  let haPortPolicyFn = null;
  let inboundHaStreamFn = null;
  let dbHaPeerReadyFn = null;
  let pgTunnelDisabled = false;

  const peerBeamOpQueues = new Map();

  function log(line) {
    try { onStatusLog?.(line); } catch {}
  }

  function enqueuePeerBeamOp(peerNodeId, fn) {
    const prev = peerBeamOpQueues.get(peerNodeId) || Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    peerBeamOpQueues.set(peerNodeId, next);
    const cleanup = () => { if (peerBeamOpQueues.get(peerNodeId) === next) peerBeamOpQueues.delete(peerNodeId); };
    next.then(cleanup, cleanup);
    return next;
  }

  function getState() {
    return {
      active, meshGen, startGen, clusterId, myNodeId, myRole, myCert, myNodeSecretKeyBytes,
      expectedRootPubHash, revocationListEpoch, revokedNodeIds, iceServers,
      knownTopologyPeerIds, knownTopologyPeerRoles,
    };
  }

  function isActiveFor(cid, nid) {
    return active && clusterId === cid && myNodeId === nid;
  }

  let peerLinks = null;
  let pgTunnel = null;
  let slotEnvSync = null;
  let beamBootstrap = null;
  let peerOpsSync = null;
  let writeLeaseSync = null;
  let meshDb = null;

  function getMeshStatus() {
    const peerStates = {};
    let pqcConnectedCount = 0;
    let beamLinkedCount = 0;
    for (const [pid, p] of peerLinks.peers.entries()) {
      peerStates[pid] = {
        nodeId: pid,
        pqcState: p.pqcState,
        beamLinked: Boolean(p.beamLinked),
        erlNode: p.beamLinked ? erlNodeFullName(pid) : "",
        relayPort: p.relayPort || null,
        pgRole: p.pgAnnounced?.role || "",
        pgDbName: p.pgAnnounced?.dbName || "",
        pgMajor: p.pgAnnounced?.pgMajor || null,
        slot: p.envState?.slot || "",
        appliedEnvEpoch: p.envState?.appliedEpoch ?? 0,
        stale: Boolean(p.envState?.stale),
        pgRemote: Boolean(p.envState?.pgRemoteNodeId),
        pgRemoteNodeId: p.envState?.pgRemoteNodeId || "",
        pgRemoteDbName: p.envState?.pgRemoteDbName || "",
      };
      if (p.pqcState === "pqc_ready" || p.pqcState === "beam_linked") pqcConnectedCount += 1;
      if (p.beamLinked) beamLinkedCount += 1;
    }
    const applied = slotEnvSync.getLocalAppliedSlotEnv();
    return {
      active, clusterId, beamReady: beamBootstrap.isBeamReady(), erlNode: beamBootstrap.getLocalErlNode(),
      pqcConnectedCount, beamLinkedCount, localSlot: slotEnvSync.getLocalEffectiveSlot(),
      appliedEnvEpoch: applied.epoch, appliedEnv: { ...applied.env },
      appliedPgProviderNodeId: applied.pgProviderNodeId, localStale: slotEnvSync.isLocalEnvStale(),
      pg: pgTunnel.buildPgStatus(), slotEnvConfig: slotEnvSync.getSlotEnvConfigSnapshot(), peers: peerStates,
    };
  }

  function emitMeshState() {
    try { onMeshStateChange?.(getMeshStatus()); } catch {}
  }

  function handleMeshPlainFrame(peer, plain) {
    if (peer.closed || !peer.channel || peerLinks.peers.get(peer.nodeId) !== peer) return;
    const frame = decodeMeshFrame(plain);
    const { msgType, streamId, port, payload } = frame;

    if (msgType === MESH_MSG_BEAM_READY) { beamBootstrap.handleBeamReadyMsg(peer); return; }
    if (msgType === MESH_MSG_PG_ANNOUNCE) { if (!pgTunnelDisabled) pgTunnel.handlePgAnnounce(peer, payload); return; }
    if (msgType === MESH_MSG_SLOT_ENV) { slotEnvSync.handleSlotEnvMsg(peer, payload); return; }
    if (msgType === MESH_MSG_NODE_ENV_STATE) { slotEnvSync.handleNodeEnvState(peer, payload); return; }
    if ((msgType >= MESH_MSG_GUEST_ACCESS && msgType <= MESH_MSG_ADMIN_ACK) || msgType === MESH_MSG_AGENT_PRESENCE) {
      peerOpsSync.handleFrame(peer, msgType, payload);
      return;
    }
    if (msgType === MESH_MSG_WRITE_LEASE_REQ || msgType === MESH_MSG_WRITE_LEASE_ACK) {
      writeLeaseSync.handleFrame(peer, msgType, payload);
      return;
    }
    if (isDbMeshMsgType(msgType)) {
      meshDb.handleFrame(peer, frame);
      return;
    }
    if (msgType >= MESH_MSG_TAG_CODE_ANNOUNCE && msgType <= MESH_MSG_TAG_CODE_CRDT) {
      const peerRole = peer.session?.peerCert?.role;
      if (!CODE_SYNC_ROLES.has(myRole) || !CODE_SYNC_ROLES.has(peerRole)) return;
      try {
        tagCodeFrameHandler?.({
          peerId: peer.nodeId, peerRole, peerVariant: peer.session?.peerCert?.variant || "primary",
          msgType, streamId, port, payload,
        });
      } catch {}
      return;
    }
    relayBridge.handleStreamFrame(peer, frame);
  }

  function handleMeshAeadBytes(peer, aeadBytes) {
    if (peer.closed || !peer.channel || peerLinks.peers.get(peer.nodeId) !== peer) return;
    if (peerLinks.isPeerCertExpired(peer)) {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      peerLinks.teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
      return;
    }
    let plain;
    try {
      plain = peer.channel.decrypt(aeadBytes);
    } catch {
      log(`[cluster-mesh] AEAD verification failed for ${peer.nodeId}; tearing down link`);
      peerLinks.teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false });
      return;
    }
    handleMeshPlainFrame(peer, plain);
  }

  const meshBulk = createMeshBulkManager({
    onPeerBulkPlainFrame: (peer, plain) => {
      if (peerLinks.isPeerCertExpired(peer)) {
        log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
        peerLinks.teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
        return;
      }
      handleMeshPlainFrame(peer, plain);
    },
    log,
  });

  const relayBridge = createMeshRelayBridge({
    getVm,
    getMyRole: () => myRole,
    isLocalPgShared: () => !pgTunnelDisabled && Boolean(pgTunnel.getLocalPgProvider()),
    getHaPortPolicy: (peer, targetPort) => (typeof haPortPolicyFn === "function" ? haPortPolicyFn(peer, targetPort) : null),
    onInboundHaStream: (peer, streamId, targetPort) =>
      typeof inboundHaStreamFn === "function" ? inboundHaStreamFn(peer, streamId, targetPort) : null,
    isPeerCertExpired: (peer) => peerLinks.isPeerCertExpired(peer),
    getPeer: (pid) => peerLinks.peers.get(pid),
    onPeerCertExpired: (peer) => {
      log(`[cluster-mesh] Peer certificate expired for ${peer.nodeId}`);
      peerLinks.teardownPeer(peer.nodeId, { expectedPeer: peer, scheduleReconnect: false, disconnectBeam: true });
    },
    enqueueEncryptedMeshFrame,
    sendMeshControlFrame,
    meshBulk,
    log,
  });

  beamBootstrap = createBeamBootstrapController({
    tidewaveEval: resolvedTidewaveEval, hasCustomEval, getVm, getState,
    getPeer: (pid) => peerLinks.peers.get(pid), getPeers: () => peerLinks.peers,
    relayBridge, enqueuePeerBeamOp, sendMeshControlFrame, emitMeshState, log,
    reconnectDelaysMs, deferBeamBootstrap,
  });

  pgTunnel = createPgTunnelController({
    getVm, getState, getPeers: () => peerLinks.peers, getPeer: (pid) => peerLinks.peers.get(pid),
    isPeerCertExpired: (peer) => peerLinks.isPeerCertExpired(peer),
    getLocalEffectiveSlot: () => slotEnvSync.getLocalEffectiveSlot(),
    getLocalAppliedSlotEnv: () => slotEnvSync.getLocalAppliedSlotEnv(),
    hasPendingControlSlotEnv: () => slotEnvSync.hasPendingControlSlotEnv(),
    relayBridge, sendMeshControlFrame,
    sendNodeEnvStateToPeers: () => slotEnvSync.sendNodeEnvStateToPeers(),
    emitMeshState, onClusterPgChange, log, slotEnvWaitMs,
  });

  slotEnvSync = createSlotEnvSyncController({
    getState, getPeers: () => peerLinks.peers, getPeer: (pid) => peerLinks.peers.get(pid),
    getActiveRemotePg: () => pgTunnel.getActiveRemotePg(),
    isSlotEnvFallbackExpired: () => pgTunnel.isSlotEnvFallbackExpired(),
    clearSlotEnvFallbackTimer: () => pgTunnel.clearSlotEnvFallbackTimer(),
    reconcileRemotePgProvider: () => (pgTunnelDisabled ? undefined : pgTunnel.reconcileRemotePgProvider()),
    sendMeshControlFrame, emitMeshState, onSlotEnvChange, signSlotEnvEpoch, verifySlotEnvEpoch, log,
  });

  peerOpsSync = createPeerOpsSyncController({
    getState, getPeers: () => peerLinks.peers, getPeer: (pid) => peerLinks.peers.get(pid),
    sendMeshControlFrame, onRemoteApprovalMode, onRemoteGuestDecision,
    onRemoteEnrollDecision, onRemoteAdminCmd, emitMeshState, log,
  });

  writeLeaseSync = createWriteLeaseSyncController({
    getState, getPeer: (pid) => peerLinks.peers.get(pid), sendMeshControlFrame,
    getCoordinatorContext: getWriteLeaseContext, now: currentTimeMs,
  });

  meshDb = createMeshDbDispatcher({
    sendMeshControlFrame,
    sendBulkPlainFrame: meshBulk.sendBulkPlainFrame,
    isBulkReady: meshBulk.isBulkReady,
    getPeers: () => peerLinks.peers,
  });

  peerLinks = createPeerLinkManager({
    RTCPeerConnectionImpl, sendNodeSignal, handshakeTimeoutMs, connectTimeoutMs, reconnectDelaysMs,
    currentTimeMs, getState,
    setRevocationListEpoch: (epoch) => { revocationListEpoch = epoch; },
    getVm, relayBridge, meshBulk,
    isPgTunnelPeer: (peer) => !pgTunnelDisabled && pgTunnel.isPgTunnelPeer(peer),
    onPeerHandshakeComplete: (peer) => {
      if (myRole === "control") slotEnvSync.sendSlotEnvToPeer(peer);
      if (!pgTunnelDisabled && pgTunnel.getLocalPgProvider() && (myRole === "db" || myRole === "control")) {
        pgTunnel.sendPgAnnounceToPeer(peer);
      }
      slotEnvSync.sendNodeEnvStateToPeer(peer);
      peerOpsSync.sendInitialSyncToPeer(peer);
      emitMeshState();
      if (CODE_SYNC_ROLES.has(myRole) && CODE_SYNC_ROLES.has(peer.session?.peerCert?.role)) {
        try {
          peerPqcReadyHandler?.({
            nodeId: peer.nodeId, role: peer.session.peerCert.role,
            variant: peer.session.peerCert.variant || "primary",
            label: peer.session.peerCert.label || peer.nodeId,
          });
        } catch {}
      }
      try {
        dbHaPeerReadyFn?.({ nodeId: peer.nodeId, role: peer.session?.peerCert?.role || "web" });
      } catch {}
      beamBootstrap.triggerPrepareBeamForPeer(peer);
    },
    onPeerAeadBytes: handleMeshAeadBytes,
    onDisconnectBeamPeer: (peerNodeId) => beamBootstrap.disconnectPeer(peerNodeId),
    onPeerDisconnected: (peerNodeId) => {
      peerOpsSync.onPeerDisconnected(peerNodeId);
      writeLeaseSync.onPeerDisconnected(peerNodeId);
      try { peerDisconnectedHandler?.(peerNodeId); } catch {}
    },
    onPeerPgLost: () => { if (!pgTunnelDisabled) void pgTunnel.reconcileRemotePgProvider(); },
    emitMeshState, log,
  });

  function isEligibleCodeSyncPeer(peer) {
    if (!peer || peer.closed || !peer.channel) return false;
    if (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") return false;
    if (peerLinks.isPeerCertExpired(peer)) return false;
    return CODE_SYNC_ROLES.has(peer.session?.peerCert?.role);
  }

  function sendTagCodeFrame(peerId, msgType, streamId, payload, { bulk } = {}) {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return Promise.resolve(false);
    if (msgType < MESH_MSG_TAG_CODE_ANNOUNCE || msgType > MESH_MSG_TAG_CODE_CRDT) return Promise.resolve(false);
    const peer = peerLinks.peers.get(peerId);
    if (!isEligibleCodeSyncPeer(peer)) return Promise.resolve(false);
    const useBulkLane = bulk !== undefined ? Boolean(bulk) : TAG_CODE_BULK_TYPES.has(msgType);
    if (useBulkLane) return enqueueTagCodeBulkFrame(peer, msgType, streamId >>> 0, payload);
    return enqueueEncryptedMeshFrame(peer, msgType, streamId >>> 0, TAG_CODE_PORT, payload, null).then(
      (sent) => sent !== false, () => false
    );
  }

  function broadcastTagCodeFrame(msgType, payload, { filter = null, bulk } = {}) {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return Promise.resolve([]);
    if (msgType < MESH_MSG_TAG_CODE_ANNOUNCE || msgType > MESH_MSG_TAG_CODE_CRDT) return Promise.resolve([]);
    const sends = [];
    for (const peer of peerLinks.peers.values()) {
      if (!isEligibleCodeSyncPeer(peer)) continue;
      const peerInfo = {
        nodeId: peer.nodeId, role: peer.session.peerCert.role,
        variant: peer.session.peerCert.variant || "primary",
        label: peer.session.peerCert.label || peer.nodeId, pqcState: peer.pqcState,
      };
      if (typeof filter === "function" && !filter(peer.nodeId, peerInfo)) continue;
      sends.push(sendTagCodeFrame(peer.nodeId, msgType, 0, payload, { bulk }));
    }
    return Promise.all(sends);
  }

  function setTagCodeFrameHandler(fn) { tagCodeFrameHandler = typeof fn === "function" ? fn : null; }

  function setCodeSyncPeerHandlers({ onPeerPqcReady: onReady, onPeerDisconnected: onDisc } = {}) {
    if (onReady !== undefined) peerPqcReadyHandler = typeof onReady === "function" ? onReady : null;
    if (onDisc !== undefined) peerDisconnectedHandler = typeof onDisc === "function" ? onDisc : null;
  }

  function getCodeSyncPeers() {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return [];
    const out = [];
    for (const peer of peerLinks.peers.values()) {
      if (!isEligibleCodeSyncPeer(peer)) continue;
      out.push({
        nodeId: peer.nodeId, role: peer.session.peerCert.role,
        variant: peer.session.peerCert.variant || "primary",
        label: peer.session.peerCert.label || peer.nodeId, pqcState: peer.pqcState,
      });
    }
    return out;
  }

  function getKnownTopologyCodeSyncPeerCount() {
    if (!active || !CODE_SYNC_ROLES.has(myRole)) return 0;
    let count = 0;
    for (const pid of knownTopologyPeerIds) {
      const r = knownTopologyPeerRoles.get(pid);
      if (!r || CODE_SYNC_ROLES.has(r)) count += 1;
    }
    return count;
  }

  function getTagCodeLaneStats(peerId) {
    const peer = peerLinks.peers.get(peerId);
    if (!peer || !peer.tagCodeLane) return null;
    return {
      queued: peer.tagCodeLane.queue.length,
      inFlight: peer.tagCodeLane.inFlight,
      waitingLowWater: peer.tagCodeLane.waitingLowWater,
    };
  }

  function setDbHaHooks({ getHaPortPolicy, onInboundHaStream, onDbFrame, onPeerPqcReady: onHaReady, disableLegacyPgTunnel } = {}) {
    if (getHaPortPolicy !== undefined) haPortPolicyFn = typeof getHaPortPolicy === "function" ? getHaPortPolicy : null;
    if (onInboundHaStream !== undefined) inboundHaStreamFn = typeof onInboundHaStream === "function" ? onInboundHaStream : null;
    if (onHaReady !== undefined) dbHaPeerReadyFn = typeof onHaReady === "function" ? onHaReady : null;
    if (onDbFrame !== undefined) meshDb.setHandler(onDbFrame);
    if (disableLegacyPgTunnel !== undefined) {
      const next = Boolean(disableLegacyPgTunnel);
      if (next && !pgTunnelDisabled) pgTunnel.resetOnStop();
      pgTunnelDisabled = next;
    }
  }

  function openOutboundHaStream(peerNodeId, targetPort, duplexConn) {
    const peer = peerLinks.peers.get(peerNodeId);
    if (!peer || peer.closed || (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked")) {
      try { duplexConn?.close?.(); } catch {}
      return null;
    }
    return relayBridge.handleOutboundVsockStream(peer, targetPort, duplexConn);
  }

  function closeStreamsForPort(targetPort, { direction = null } = {}) {
    for (const peer of peerLinks.peers.values()) {
      relayBridge.closeStreamsMatching(
        peer,
        (entry) => entry.targetPort === targetPort && (!direction || entry.direction === direction),
        { notifyRemote: true, gracefulDrain: false }
      );
    }
  }

  function sendDbJson(peerNodeId, msgType, obj) {
    const peer = peerLinks.peers.get(peerNodeId);
    return peer ? meshDb.sendDbJson(peer, msgType, obj) : false;
  }

  function sendDbBulkChunk(peerNodeId, streamId, payloadBytes) {
    const peer = peerLinks.peers.get(peerNodeId);
    return peer ? meshDb.sendDbBulkChunk(peer, streamId, payloadBytes) : Promise.resolve(false);
  }

  function getOnlinePqcPeers() {
    const out = [];
    for (const peer of peerLinks.peers.values()) {
      if (peer.closed || (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked")) continue;
      if (peerLinks.isPeerCertExpired(peer)) continue;
      out.push({
        nodeId: peer.nodeId, role: peer.session?.peerCert?.role || "web",
        label: peer.session?.peerCert?.label || peer.nodeId, bulkReady: meshBulk.isBulkReady(peer),
      });
    }
    return out;
  }

  function start({
    clusterId: cid, nodeId, role = "web", nodeCert, nodeSecretKeyB64, rootPubHash,
    revocationList = null, iceServers: servers = [],
    deferBeamBootstrap: startDeferBeamBootstrap = undefined,
    initialApprovalMode = "open", initialApprovalEpoch = 0,
  }) {
    if (!cid || !CLUSTER_ID_RE.test(cid) || !nodeId || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid cluster mesh start parameters");
    }
    const normalizedRootHash = typeof rootPubHash === "string" ? rootPubHash.toLowerCase() : "";
    if (!SHA512_HEX_RE.test(normalizedRootHash)) {
      throw new Error("Cluster mesh requires a valid 128-hex expectedRootPubHash");
    }
    stop({ clearPrimary: false });
    meshGen += 1;
    startGen += 1;
    active = true;
    clusterId = cid;
    myNodeId = nodeId;
    myRole = role || "web";
    myCert = nodeCert;
    myNodeSecretKeyBytes = base64UrlToBytes(nodeSecretKeyB64);
    expectedRootPubHash = normalizedRootHash;
    revocationListEpoch = 0;
    revokedNodeIds = new Set();
    if (revocationList) peerLinks.applyVerifiedRevocationList(revocationList);
    iceServers = Array.isArray(servers) ? servers.slice() : [];
    knownTopologyPeerIds = new Set();
    knownTopologyPeerRoles = new Map();
    pgTunnel.resetForStart();
    const deferBoot = beamBootstrap.resetForStart({ startDeferBeamBootstrap });
    slotEnvSync.resetForStart(myRole);
    peerOpsSync.resetForStart({ initialApprovalMode, initialApprovalEpoch, localNodeId: nodeId });
    emitMeshState();
    if (!deferBoot) void beamBootstrap.ensureGuestBeamBootstrapped();
  }

  function updateRevocations(revocationList) {
    if (!active || !clusterId || !expectedRootPubHash) return false;
    return peerLinks.applyVerifiedRevocationList(revocationList);
  }

  function updateLocalCert(newCert) {
    if (!active || !clusterId || !myNodeId) return false;
    if (!newCert || typeof newCert !== "object" || !newCert.payload || typeof newCert.sigB64 !== "string") return false;
    if (newCert.payload.clusterId !== clusterId || newCert.payload.nodeId !== myNodeId) return false;
    const curIssued = Number.isSafeInteger(myCert?.payload?.issuedAt) ? myCert.payload.issuedAt : 0;
    const nextIssued = Number.isSafeInteger(newCert.payload.issuedAt) ? newCert.payload.issuedAt : 0;
    if (nextIssued < curIssued) return false;
    myCert = newCert;
    log(`[cluster-mesh] Refreshed local node certificate (expires ${newCert.payload.expiresAt})`);
    return true;
  }

  function syncTopology(nodesList = [], nextIceServers = null) {
    if (!active || !myNodeId) return;
    if (Array.isArray(nextIceServers) && nextIceServers.length > 0) iceServers = nextIceServers.slice();
    const nextPeerIds = new Set();
    const nextPeerRoles = new Map();
    for (const n of nodesList || []) {
      if (!n || typeof n.nodeId !== "string" || !NODE_ID_RE.test(n.nodeId)) continue;
      if (n.nodeId === myNodeId || revokedNodeIds.has(n.nodeId)) continue;
      nextPeerIds.add(n.nodeId);
      if (typeof n.role === "string" && VALID_MESH_ROLES.has(n.role)) nextPeerRoles.set(n.nodeId, n.role);
    }
    knownTopologyPeerIds = nextPeerIds;
    knownTopologyPeerRoles = nextPeerRoles;
    if (!pgTunnelDisabled) pgTunnel.checkFallbackTimerAfterTopologyChange();
    peerLinks.syncTopologyPeers(nextPeerIds);
  }

  async function rebootstrapGuestBeam() {
    await beamBootstrap.rebootstrapGuestBeam({
      onBeforeRebootstrap: () => {
        if (!pgTunnelDisabled) void pgTunnel.reconcileRemotePgProvider();
        if (Object.keys(slotEnvSync.getLocalAppliedSlotEnv().env || {}).length > 0) {
          slotEnvSync.emitSlotEnvChange({ apply: true });
        }
      },
    });
  }

  function stop({ clearPrimary = true } = {}) {
    const beamStopSnapshot = beamBootstrap.beginStop(myNodeId);
    meshGen += 1;
    const stopStartGen = startGen;
    active = false;
    knownTopologyPeerIds.clear();
    knownTopologyPeerRoles.clear();
    const { hadAppliedEnv } = slotEnvSync.resetOnStop();
    const { hadRemotePg } = pgTunnel.resetOnStop();
    peerOpsSync.resetOnStop();
    writeLeaseSync.resetOnStop();
    peerLinks.teardownAllPeers();
    const prevPeerQueues = Array.from(peerBeamOpQueues.values());
    relayBridge.clearRelayPorts();
    if (myNodeSecretKeyBytes) {
      try { myNodeSecretKeyBytes.fill(0); } catch {}
      myNodeSecretKeyBytes = null;
    }
    clusterId = null;
    myNodeId = null;
    myCert = null;
    expectedRootPubHash = "";
    revocationListEpoch = 0;
    revokedNodeIds.clear();
    beamBootstrap.finishStop({
      clearPrimary, stopStartGen, getStartGen: () => startGen, prevPeerQueues, snapshot: beamStopSnapshot,
    });
    if (hadRemotePg) pgTunnel.emitClusterPgChange(null);
    if (hadAppliedEnv) slotEnvSync.emitSlotEnvChange({ apply: true, env: {}, slot: "" });
    emitMeshState();
  }

  return {
    start, stop, isActiveFor, syncTopology, updateRevocations, updateLocalCert,
    setLocalPgProvider: pgTunnel.setLocalPgProvider,
    setSlotEnvConfig: slotEnvSync.setSlotEnvConfig,
    restoreSlotEnvConfig: slotEnvSync.restoreSlotEnvConfig,
    stageSlotEnv: slotEnvSync.stageSlotEnv,
    applySlotEnv: slotEnvSync.applySlotEnv,
    setLocalEffectiveSlot: (slot) => { slotEnvSync.setLocalEffectiveSlot(slot); writeLeaseSync.onPolicyOrTagChanged(slot); },
    handleNodeSignal: peerLinks.handleNodeSignal,
    rebootstrapGuestBeam,
    sendTagCodeFrame, broadcastTagCodeFrame, setTagCodeFrameHandler, setCodeSyncPeerHandlers,
    getCodeSyncPeers, getKnownTopologyCodeSyncPeerCount, getTagCodeLaneStats,
    setDbHaHooks, openOutboundHaStream, closeStreamsForPort,
    sendDbJson, broadcastDbJson: meshDb.broadcastDbJson, sendDbBulkChunk, getOnlinePqcPeers,
    publishApprovalMode: peerOpsSync.publishApprovalMode,
    publishLocalGuestRoster: peerOpsSync.publishLocalGuestRoster,
    publishLocalAgentPresence: peerOpsSync.publishLocalAgentPresence,
    acquireWriteLease: writeLeaseSync.acquireWriteLease,
    renewWriteLease: writeLeaseSync.renewWriteLease,
    releaseWriteLease: writeLeaseSync.releaseWriteLease,
    sendGuestDecision: peerOpsSync.sendGuestDecision,
    publishLocalEnrollApprovals: peerOpsSync.publishLocalEnrollApprovals,
    sendEnrollDecision: peerOpsSync.sendEnrollDecision,
    hasOnlineControlPeer: peerOpsSync.hasOnlineControlPeer,
    sendAdminCmd: peerOpsSync.sendAdminCmd,
    getPeerOpsSnapshot: peerOpsSync.getSnapshot,
    getStatus: getMeshStatus,
  };
}
