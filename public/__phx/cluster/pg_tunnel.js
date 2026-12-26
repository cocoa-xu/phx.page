// ============================================================================
// Cluster Shared PostgreSQL Discovery, Announce, and Local :15432 Tunnel
// ============================================================================
// Announces local PostgreSQL availability (major 17/18/19) from db/control
// nodes over PQC AEAD channels, selects the best provider per slot assignment,
// and maintains the guest loopback :15432 vsock tunnel.

import { SUPPORTED_PG_MAJORS } from "./core/db_charter.js";
import {
  MESH_MSG_PG_ANNOUNCE,
  PG_TUNNEL_LOCAL_PORT,
  POSTGRES_MESH_PORT,
  isValidClusterPgDbName,
  utf8Dec,
  utf8Enc,
} from "./mesh_codec.js";
import { listenGuestVsock } from "./mesh_relay_bridge.js";

function normalizeTunnelPgMajor(val, fallback = 17) {
  return Number.isInteger(val) && SUPPORTED_PG_MAJORS.includes(val) ? val : fallback;
}

export function createPgTunnelController({
  getVm = null,
  getState,
  getPeers,
  getPeer,
  isPeerCertExpired,
  getLocalEffectiveSlot,
  getLocalAppliedSlotEnv,
  hasPendingControlSlotEnv,
  relayBridge,
  sendMeshControlFrame,
  sendNodeEnvStateToPeers,
  emitMeshState,
  onClusterPgChange = null,
  log,
  slotEnvWaitMs = 1500,
}) {
  let localPgProvider = null; // null | { dbName, pgMajor }
  let activeRemotePg = null; // null | { active: true, host: "127.0.0.1", port: 15432, dbName, pgMajor, providerNodeId, providerRole, ... }
  let pgVsockListener = null;
  let pgTunnelPeer = null;
  let pgTunnelVm = null;
  let pgReconcileQueue = Promise.resolve();
  let slotEnvFallbackTimer = null;
  let slotEnvFallbackExpired = false;

  function emitClusterPgChange(info) {
    try {
      onClusterPgChange?.(info ? { ...info } : null);
    } catch {}
  }

  function clearSlotEnvFallbackTimer() {
    if (slotEnvFallbackTimer) {
      clearTimeout(slotEnvFallbackTimer);
      slotEnvFallbackTimer = null;
    }
  }

  function isSlotEnvFallbackExpired() {
    return slotEnvFallbackExpired;
  }

  function isPgTunnelPeer(peer) {
    return pgTunnelPeer === peer;
  }

  function getLocalPgProvider() {
    return localPgProvider;
  }

  function getActiveRemotePg() {
    return activeRemotePg;
  }

  function sendPgAnnounceToPeer(peer) {
    const { myRole } = getState();
    if (!peer || peer.closed || !peer.channel) return;
    if (myRole !== "db" && myRole !== "control") return;
    const msg = localPgProvider
      ? { active: true, dbName: localPgProvider.dbName, pgMajor: localPgProvider.pgMajor }
      : { active: false };
    const payloadBytes = utf8Enc.encode(JSON.stringify(msg));
    sendMeshControlFrame(peer, MESH_MSG_PG_ANNOUNCE, 0, POSTGRES_MESH_PORT, payloadBytes);
  }

  function pickBestRemotePgProvider() {
    const { active, meshGen, myNodeId, myRole } = getState();
    if (!active || myRole === "db") return null;
    const explicitTarget = getLocalAppliedSlotEnv().pgProviderNodeId || "";

    // If this slot explicitly pins itself to our own local PG provider, do NOT tunnel remotely
    if (explicitTarget && explicitTarget === myNodeId) {
      return null;
    }

    const candidates = [];
    for (const peer of getPeers().values()) {
      if (
        peer.closed ||
        (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked") ||
        !peer.pgAnnounced ||
        isPeerCertExpired(peer)
      ) {
        continue;
      }
      const pRole = peer.pgAnnounced.role;
      if (pRole !== "db" && pRole !== "control") continue;
      candidates.push({
        peer,
        providerNodeId: peer.nodeId,
        providerRole: pRole,
        dbName: peer.pgAnnounced.dbName,
        pgMajor: normalizeTunnelPgMajor(peer.pgAnnounced.pgMajor, 17),
      });
    }

    if (explicitTarget) {
      return candidates.find((c) => c.providerNodeId === explicitTarget) || null;
    }

    // Default progressive mode: if control is already co-hosting local PG 17, keep control uninterrupted
    // until user explicitly stages a dedicated DB node for a slot!
    if (myRole === "control" && localPgProvider) {
      return null;
    }

    if (candidates.length === 0) return null;
    // Prefer co-located control PG 17 when no slot override is set (keeps Blue uninterrupted when
    // a dedicated db node joins for Green staging); fall back to dedicated db node if control is not hosting PG.
    candidates.sort((a, b) => {
      const rankA = a.providerRole === "control" ? 0 : 1;
      const rankB = b.providerRole === "control" ? 0 : 1;
      if (rankA !== rankB) return rankA - rankB;
      return a.providerNodeId < b.providerNodeId ? -1 : a.providerNodeId > b.providerNodeId ? 1 : 0;
    });
    const best = candidates[0];
    if (myRole !== "control" && best.providerRole === "db" && hasPendingControlSlotEnv()) {
      if (!slotEnvFallbackTimer) {
        const myGen = meshGen;
        slotEnvFallbackTimer = setTimeout(() => {
          slotEnvFallbackTimer = null;
          const cur = getState();
          if (myGen !== cur.meshGen || !cur.active) return;
          slotEnvFallbackExpired = true;
          void reconcileRemotePgProvider();
        }, Math.max(50, slotEnvWaitMs));
        slotEnvFallbackTimer.unref?.();
      }
      return null;
    }
    return best;
  }

  function closeRemotePgTunnelSync() {
    if (pgVsockListener) {
      try { pgVsockListener.close?.(); } catch {}
      pgVsockListener = null;
    }
    const prevPeer = pgTunnelPeer;
    const prevVm = pgTunnelVm;
    pgTunnelPeer = null;
    pgTunnelVm = null;
    if (prevPeer && !prevPeer.closed) {
      relayBridge.closeStreamsMatching(
        prevPeer,
        (entry) => entry.direction === "outbound" && entry.targetPort === POSTGRES_MESH_PORT,
        { notifyRemote: true, gracefulDrain: false }
      );
    }
    return prevVm;
  }

  function reconcileRemotePgProvider() {
    const myGen = getState().meshGen;
    const next = pgReconcileQueue
      .catch(() => {})
      .then(async () => {
        if (myGen !== getState().meshGen) return;
        const best = pickBestRemotePgProvider();
        const vm = typeof getVm === "function" ? getVm() : null;
        const localSlot = getLocalEffectiveSlot();
        const slotEnv = { ...getLocalAppliedSlotEnv().env };

        if (!best) {
          const hadActive = Boolean(activeRemotePg);
          const prevVm = closeRemotePgTunnelSync();
          activeRemotePg = null;
          if (prevVm) {
            await relayBridge.stopGuestVsockRelay(prevVm, PG_TUNNEL_LOCAL_PORT);
          } else if (vm) {
            await relayBridge.stopGuestVsockRelay(vm, PG_TUNNEL_LOCAL_PORT);
          }
          if (hadActive) {
            log("[cluster-mesh] Shared PostgreSQL tunnel closed on 15432");
            emitClusterPgChange(null);
            sendNodeEnvStateToPeers();
            emitMeshState();
          }
          return;
        }

        const envFp = JSON.stringify(slotEnv);
        if (
          activeRemotePg &&
          activeRemotePg.providerNodeId === best.providerNodeId &&
          activeRemotePg.dbName === best.dbName &&
          activeRemotePg.pgMajor === best.pgMajor &&
          pgTunnelPeer === best.peer &&
          pgTunnelVm === vm
        ) {
          if (activeRemotePg.envFp !== envFp || activeRemotePg.slot !== localSlot) {
            activeRemotePg.slot = localSlot;
            activeRemotePg.env = slotEnv;
            activeRemotePg.envFp = envFp;
            emitMeshState();
          }
          return;
        }

        const prevVm = closeRemotePgTunnelSync();
        if (prevVm && prevVm !== vm) {
          await relayBridge.stopGuestVsockRelay(prevVm, PG_TUNNEL_LOCAL_PORT);
        }

        if (vm) {
          const listener = listenGuestVsock(vm, PG_TUNNEL_LOCAL_PORT, (conn) =>
            relayBridge.handleOutboundVsockStream(best.peer, POSTGRES_MESH_PORT, conn)
          );
          if (listener) {
            pgVsockListener = listener;
          }
          try {
            await relayBridge.startGuestVsockRelay(vm, PG_TUNNEL_LOCAL_PORT);
          } catch (err) {
            closeRemotePgTunnelSync();
            log(`[cluster-mesh] Failed starting PG ${best.pgMajor} tunnel relay 15432 (${err?.message || err})`);
            return;
          }
        }

        const cur = getState();
        if (
          myGen !== cur.meshGen ||
          !cur.active ||
          best.peer.closed ||
          getPeer(best.providerNodeId) !== best.peer
        ) {
          const staleVm = closeRemotePgTunnelSync();
          if (staleVm) await relayBridge.stopGuestVsockRelay(staleVm, PG_TUNNEL_LOCAL_PORT);
          return;
        }

        pgTunnelPeer = best.peer;
        pgTunnelVm = vm;
        activeRemotePg = {
          active: true,
          host: "127.0.0.1",
          port: PG_TUNNEL_LOCAL_PORT,
          dbName: best.dbName,
          pgMajor: best.pgMajor,
          providerNodeId: best.providerNodeId,
          providerRole: best.providerRole,
          slot: localSlot,
          env: slotEnv,
          envFp,
        };
        log(
          `[cluster-mesh] Shared PostgreSQL ${best.pgMajor} tunnel ready on 127.0.0.1:${PG_TUNNEL_LOCAL_PORT} -> ${best.providerNodeId} (${best.dbName})`
        );
        emitClusterPgChange(activeRemotePg);
        sendNodeEnvStateToPeers();
        emitMeshState();
      });
    pgReconcileQueue = next.catch(() => {});
    return next;
  }

  function setLocalPgProvider(info) {
    const { active, myRole } = getState();
    if (!info || !info.active) {
      const wasProviding = Boolean(localPgProvider);
      localPgProvider = null;
      for (const peer of getPeers().values()) {
        if (peer.closed) continue;
        relayBridge.closeStreamsMatching(
          peer,
          (entry) => entry.direction === "inbound" && entry.targetPort === POSTGRES_MESH_PORT,
          { notifyRemote: true, gracefulDrain: false }
        );
        if (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked") {
          sendPgAnnounceToPeer(peer);
        }
      }
      if (wasProviding) {
        log("[cluster-mesh] Stopped sharing local PostgreSQL with cluster");
        emitMeshState();
      }
      void reconcileRemotePgProvider();
      return true;
    }

    if (!active || (myRole !== "db" && myRole !== "control")) {
      return false;
    }
    const dbName = typeof info.dbName === "string" ? info.dbName.trim() : "";
    if (!isValidClusterPgDbName(dbName)) {
      throw new Error("Invalid or reserved PostgreSQL database name for cluster provider");
    }
    const pgMajor = normalizeTunnelPgMajor(info.pgMajor, 17);
    const changed =
      !localPgProvider || localPgProvider.dbName !== dbName || localPgProvider.pgMajor !== pgMajor;
    localPgProvider = { dbName, pgMajor };
    for (const peer of getPeers().values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        sendPgAnnounceToPeer(peer);
      }
    }
    if (changed) {
      log(`[cluster-mesh] Sharing local PostgreSQL ${pgMajor} (${dbName}) with authenticated cluster peers`);
      emitMeshState();
    }
    return true;
  }

  function handlePgAnnounce(peer, payload) {
    const { myRole } = getState();
    const peerRole = peer.session?.peerCert?.role;
    if (peerRole !== "db" && peerRole !== "control") {
      log(
        `[cluster-mesh] Ignored unauthorized PG announce from ${peer.nodeId} (${peerRole || "unknown"})`
      );
      return;
    }
    if (myRole === "db") return;
    if (!payload || payload.byteLength > 512) return;

    let msg;
    try {
      msg = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.active === true) {
      if (typeof msg.dbName !== "string" || !isValidClusterPgDbName(msg.dbName)) {
        log(`[cluster-mesh] Ignored invalid or reserved dbName in PG announce from ${peer.nodeId}`);
        return;
      }
      let pgMajor = 17;
      if (msg.pgMajor !== undefined) {
        if (!Number.isInteger(msg.pgMajor) || !SUPPORTED_PG_MAJORS.includes(msg.pgMajor)) {
          log(`[cluster-mesh] Ignored invalid pgMajor in PG announce from ${peer.nodeId}`);
          return;
        }
        pgMajor = msg.pgMajor;
      }
      peer.pgAnnounced = { dbName: msg.dbName, role: peerRole, pgMajor };
    } else {
      peer.pgAnnounced = null;
    }
    emitMeshState();
    void reconcileRemotePgProvider();
  }

  function checkFallbackTimerAfterTopologyChange() {
    if (slotEnvFallbackTimer && !hasPendingControlSlotEnv()) {
      clearSlotEnvFallbackTimer();
      void reconcileRemotePgProvider();
    }
  }

  function buildPgStatus() {
    const { myRole, myNodeId } = getState();
    const providers = [];
    if (localPgProvider && (myRole === "db" || myRole === "control") && myNodeId) {
      providers.push({
        nodeId: myNodeId,
        role: myRole,
        dbName: localPgProvider.dbName,
        pgMajor: localPgProvider.pgMajor,
        isSelf: true,
      });
    }
    for (const [pid, p] of getPeers().entries()) {
      if (
        !p.closed &&
        (p.pqcState === "pqc_ready" || p.pqcState === "beam_linked") &&
        p.pgAnnounced &&
        !isPeerCertExpired(p)
      ) {
        providers.push({
          nodeId: pid,
          role: p.pgAnnounced.role,
          dbName: p.pgAnnounced.dbName,
          pgMajor: normalizeTunnelPgMajor(p.pgAnnounced.pgMajor, 17),
          isSelf: false,
        });
      }
    }
    providers.sort((a, b) => {
      const rA = a.role === "db" ? 0 : 1;
      const rB = b.role === "db" ? 0 : 1;
      if (rA !== rB) return rA - rB;
      return a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0;
    });
    return {
      providing: Boolean(localPgProvider && (myRole === "db" || myRole === "control")),
      localDbName: localPgProvider?.dbName || "",
      localPgMajor: localPgProvider?.pgMajor || null,
      remote: activeRemotePg ? { ...activeRemotePg } : null,
      providers,
    };
  }

  function resetForStart() {
    clearSlotEnvFallbackTimer();
    slotEnvFallbackExpired = false;
  }

  function resetOnStop() {
    clearSlotEnvFallbackTimer();
    slotEnvFallbackExpired = false;
    localPgProvider = null;
    const hadRemotePg = Boolean(activeRemotePg);
    const prevPgVm = closeRemotePgTunnelSync();
    activeRemotePg = null;
    if (prevPgVm) {
      void relayBridge.stopGuestVsockRelay(prevPgVm, PG_TUNNEL_LOCAL_PORT);
    }
    return { hadRemotePg };
  }

  return {
    emitClusterPgChange,
    clearSlotEnvFallbackTimer,
    isSlotEnvFallbackExpired,
    isPgTunnelPeer,
    getLocalPgProvider,
    getActiveRemotePg,
    sendPgAnnounceToPeer,
    reconcileRemotePgProvider,
    setLocalPgProvider,
    handlePgAnnounce,
    checkFallbackTimerAfterTopologyChange,
    buildPgStatus,
    resetForStart,
    resetOnStop,
  };
}
