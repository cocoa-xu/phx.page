// ============================================================================
// Database HA Data-Plane Router (:15432, :5433, :5434) & Worker Renew Driver
// ============================================================================
// Sole owner of local :15432 loopback routing and inbound mesh :5433 / :5434
// streams when mode !== "local_primary". Enforces send-anchored dual-clock
// lease validity on EVERY new stream AND EVERY forwarded chunk in both
// directions, performs serving-side SCRAM-SHA-256 termination for phx_app,
// enforces D6 phx_repl ACL on :5434, blocks self-loops, bounds switchover
// pause queues, and drives unthrottled lease renewals via a Web Worker timer.

import {
  PG_TUNNEL_LOCAL_PORT,
  POSTGRES_HA_APP_PORT,
  POSTGRES_HA_REPL_PORT,
} from "./mesh_codec.js";
import { listenGuestVsock } from "./mesh_relay_bridge.js";
import {
  buildPgErrorPacket,
  buildStartupPacket,
  createBufferedByteReader,
  readPgClientStartup,
  rewriteAppStartupParams,
  terminatePgBackendAuth,
} from "./pg_wire_scram.js";

const FENCE_SWEEP_MS = 500;
const MAX_PAUSE_QUEUE = 32;
const PAUSE_QUEUE_TIMEOUT_MS = 15_000;
const LOCAL_HA_PG_PORT = POSTGRES_HA_APP_PORT; // 5433

export function createLeaseRenewDriver({ intervalMs = 5000, onTick }) {
  let worker = null;
  let blobUrl = null;
  let fallbackTimer = null;
  let running = false;

  function start() {
    if (running) return;
    running = true;
    const ms = Math.max(500, Math.trunc(intervalMs));
    if (typeof Worker === "function" && typeof Blob === "function" && typeof URL?.createObjectURL === "function") {
      try {
        const code = `const t = setInterval(() => postMessage("tick"), ${ms}); self.onmessage = () => clearInterval(t);`;
        blobUrl = URL.createObjectURL(new Blob([code], { type: "application/javascript" }));
        worker = new Worker(blobUrl);
        worker.onmessage = () => {
          if (running) try { onTick?.(); } catch {}
        };
        return;
      } catch {
        stopWorkerOnly();
      }
    }
    fallbackTimer = setInterval(() => {
      if (running) try { onTick?.(); } catch {}
    }, ms);
    fallbackTimer.unref?.();
  }

  function stopWorkerOnly() {
    if (worker) {
      try { worker.postMessage("stop"); } catch {}
      try { worker.terminate(); } catch {}
      worker = null;
    }
    if (blobUrl) {
      try { URL.revokeObjectURL(blobUrl); } catch {}
      blobUrl = null;
    }
  }

  function stop() {
    running = false;
    stopWorkerOnly();
    if (fallbackTimer) {
      clearInterval(fallbackTimer);
      fallbackTimer = null;
    }
  }

  return { start, stop, isRunning: () => running };
}

function createMemoryDuplexPair() {
  let ctrlA = null;
  let ctrlB = null;
  let closed = false;
  const closeBoth = () => {
    if (closed) return;
    closed = true;
    try { ctrlA?.close(); } catch {}
    try { ctrlB?.close(); } catch {}
  };
  const readA = new ReadableStream({ start(c) { ctrlA = c; }, cancel() { closeBoth(); } });
  const readB = new ReadableStream({ start(c) { ctrlB = c; }, cancel() { closeBoth(); } });
  const writeA = new WritableStream({
    write(chunk) { if (!closed) ctrlB.enqueue(chunk); },
    close() { try { ctrlB?.close(); } catch {} },
    abort() { closeBoth(); },
  });
  const writeB = new WritableStream({
    write(chunk) { if (!closed) ctrlA.enqueue(chunk); },
    close() { try { ctrlA?.close(); } catch {} },
    abort() { closeBoth(); },
  });
  return {
    sideA: { readable: readA, writable: writeA, close: closeBoth },
    sideB: { readable: readB, writable: writeB, close: closeBoth },
  };
}

export function createDbRouter({
  getVm,
  getLocalNodeId,
  isLeaseValid,
  openRemoteAppStream = null,
  openExternalStream = null,
  closeInboundAppMeshStreams = null,
  log = () => {},
} = {}) {
  // target: "fenced" | "local" | "remote" | "external"
  let routeTarget = "fenced";
  let remotePrimaryNodeId = "";
  let clusterDbName = "";
  let phxAppPassword = "";
  let replIngressAllowed = false;
  let appTrafficPaused = false;
  let localListener = null;
  let fenceSweepTimer = null;

  // Track active app connections (both local :15432 and inbound :5433) so fence/pause closes synchronously
  const activeAppClosers = new Set();
  const activeReplClosers = new Set();
  const pausedQueue = [];

  function trackStream(set, closeFn) {
    set.add(closeFn);
    return () => set.delete(closeFn);
  }

  function closeAllTracked(set) {
    for (const fn of Array.from(set)) {
      set.delete(fn);
      try { fn(); } catch {}
    }
  }

  function rejectPausedQueue(sqlState = "57P03", msg = "Database primary unavailable") {
    const items = pausedQueue.splice(0);
    for (const item of items) {
      clearTimeout(item.timer);
      void sendErrorAndClose(item.conn, sqlState, msg);
    }
  }

  function drainPausedQueue() {
    if (appTrafficPaused) return;
    const items = pausedQueue.splice(0);
    for (const item of items) {
      clearTimeout(item.timer);
      handleLocalAppConn(item.conn);
    }
  }

  async function sendErrorAndClose(conn, sqlState, message) {
    try {
      const w = conn.writable.getWriter();
      await w.write(buildPgErrorPacket(sqlState, message)).catch(() => {});
      await w.close().catch(() => {});
    } catch {}
    try { conn.close?.(); } catch {}
  }

  function fenceAppPlaneNow() {
    closeAllTracked(activeAppClosers);
    try { closeInboundAppMeshStreams?.(); } catch {}
  }

  function ensureLocalLeaseForApp() {
    return routeTarget === "local" && !appTrafficPaused && Boolean(isLeaseValid?.());
  }

  function startFenceSweep() {
    if (fenceSweepTimer) return;
    fenceSweepTimer = setInterval(() => {
      if (routeTarget === "local" && activeAppClosers.size > 0 && !isLeaseValid?.()) {
        log("[db-router] Local primary lease expired; fencing all active app connections");
        fenceAppPlaneNow();
      }
    }, FENCE_SWEEP_MS);
    fenceSweepTimer.unref?.();
  }

  function stopFenceSweep() {
    if (fenceSweepTimer) {
      clearInterval(fenceSweepTimer);
      fenceSweepTimer = null;
    }
  }

  async function pumpBidirectional(aReader, aWriter, bReader, bWriter, checkValid, onEnd) {
    let finished = false;
    const finish = () => {
      if (finished) return;
      finished = true;
      onEnd();
    };
    const pump = async (src, dst) => {
      try {
        while (true) {
          if (!checkValid()) {
            finish();
            return;
          }
          const { value, done } = await src.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          if (!checkValid()) {
            finish();
            return;
          }
          await dst.write(value);
        }
      } catch {
      } finally {
        finish();
      }
    };
    await Promise.allSettled([pump(aReader, bWriter), pump(bReader, aWriter)]);
  }

  async function serveLocalAppWithScram(clientConn) {
    if (!ensureLocalLeaseForApp() || !clusterDbName || !phxAppPassword) {
      await sendErrorAndClose(clientConn, "57P03", "Database primary is fenced");
      return;
    }
    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm || typeof vm.connect !== "function") {
      await sendErrorAndClose(clientConn, "57P03", "Local VM PostgreSQL unavailable");
      return;
    }

    let upstreamConn = null;
    let clientReader = null;
    let clientWriter = null;
    let upstreamReader = null;
    let upstreamWriter = null;
    let closed = false;

    const closeBoth = () => {
      if (closed) return;
      closed = true;
      try { clientReader?.cancel?.().catch(() => {}); } catch {}
      try { upstreamReader?.cancel?.().catch(() => {}); } catch {}
      try { clientWriter?.close?.().catch(() => {}); } catch {}
      try { upstreamWriter?.close?.().catch(() => {}); } catch {}
      try { clientConn.close?.(); } catch {}
      try { upstreamConn?.close?.(); } catch {}
    };
    const untrack = trackStream(activeAppClosers, closeBoth);

    try {
      clientReader = clientConn.readable.getReader();
      clientWriter = clientConn.writable.getWriter();
      const clientBuf = createBufferedByteReader(clientReader);
      const startup = await readPgClientStartup(clientBuf, clientWriter);
      if (closed || !ensureLocalLeaseForApp()) {
        await clientWriter.write(buildPgErrorPacket("57P03", "Primary lease expired")).catch(() => {});
        closeBoth();
        return;
      }
      if (startup.kind === "eof") { closeBoth(); return; }
      if (startup.kind === "error") {
        await clientWriter.write(buildPgErrorPacket("08P01", startup.message)).catch(() => {});
        closeBoth();
        return;
      }
      if (startup.kind === "cancel") {
        upstreamConn = await vm.connect(LOCAL_HA_PG_PORT);
        upstreamWriter = upstreamConn.writable.getWriter();
        await upstreamWriter.write(startup.rawBytes);
        closeBoth();
        return;
      }
      // Reject replication connections on app port 5433 / 15432
      if (startup.params.replication) {
        await clientWriter.write(buildPgErrorPacket("28000", "Replication is forbidden on app port")).catch(() => {});
        closeBoth();
        return;
      }

      upstreamConn = await vm.connect(LOCAL_HA_PG_PORT);
      if (closed || !ensureLocalLeaseForApp()) { closeBoth(); return; }
      upstreamReader = upstreamConn.readable.getReader();
      upstreamWriter = upstreamConn.writable.getWriter();

      const rewritten = rewriteAppStartupParams(startup.params, {
        user: "phx_app",
        database: clusterDbName,
      });
      await upstreamWriter.write(buildStartupPacket(rewritten));

      const upstreamBuf = createBufferedByteReader(upstreamReader);
      const authRes = await terminatePgBackendAuth({
        upstreamBufReader: upstreamBuf,
        upstreamWriter,
        clientWriter,
        password: phxAppPassword,
        allowedAuth: ["scram-sha-256"],
      });
      if (!authRes.ok || closed || !ensureLocalLeaseForApp()) {
        if (!authRes.ok && !closed) {
          await clientWriter.write(buildPgErrorPacket("28P01", authRes.error || "Auth failed")).catch(() => {});
        }
        closeBoth();
        return;
      }

      // Flush any buffered remainder bytes after startup/auth packets
      const upRem = upstreamBuf.takeRemainder();
      if (upRem.byteLength > 0) await clientWriter.write(upRem);
      const cliRem = clientBuf.takeRemainder();
      if (cliRem.byteLength > 0) await upstreamWriter.write(cliRem);

      await pumpBidirectional(
        clientReader,
        clientWriter,
        upstreamReader,
        upstreamWriter,
        () => !closed && ensureLocalLeaseForApp(),
        closeBoth
      );
    } catch {
      closeBoth();
    } finally {
      untrack();
      closeBoth();
    }
  }

  async function serveInboundReplStream(meshSideConn) {
    if (!replIngressAllowed) {
      await sendErrorAndClose(meshSideConn, "57P03", "Replication ingress disabled");
      return;
    }
    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm || typeof vm.connect !== "function") {
      await sendErrorAndClose(meshSideConn, "57P03", "Local VM PostgreSQL unavailable");
      return;
    }

    let upstreamConn = null;
    let clientReader = null;
    let clientWriter = null;
    let upstreamReader = null;
    let upstreamWriter = null;
    let closed = false;

    const closeBoth = () => {
      if (closed) return;
      closed = true;
      try { clientReader?.cancel?.().catch(() => {}); } catch {}
      try { upstreamReader?.cancel?.().catch(() => {}); } catch {}
      try { clientWriter?.close?.().catch(() => {}); } catch {}
      try { upstreamWriter?.close?.().catch(() => {}); } catch {}
      try { meshSideConn.close?.(); } catch {}
      try { upstreamConn?.close?.(); } catch {}
    };
    const untrack = trackStream(activeReplClosers, closeBoth);

    try {
      clientReader = meshSideConn.readable.getReader();
      clientWriter = meshSideConn.writable.getWriter();
      const clientBuf = createBufferedByteReader(clientReader);
      const startup = await readPgClientStartup(clientBuf, clientWriter);
      if (closed || !replIngressAllowed) { closeBoth(); return; }
      if (startup.kind === "eof") { closeBoth(); return; }
      if (startup.kind === "error") {
        await clientWriter.write(buildPgErrorPacket("08P01", startup.message)).catch(() => {});
        closeBoth();
        return;
      }
      if (startup.kind === "cancel") {
        upstreamConn = await vm.connect(LOCAL_HA_PG_PORT);
        upstreamWriter = upstreamConn.writable.getWriter();
        await upstreamWriter.write(startup.rawBytes);
        closeBoth();
        return;
      }
      // D6: Virtual port 5434 allows ONLY phx_repl with replication=... OR database=postgres
      const isPhxRepl = startup.params.user === "phx_repl";
      const isReplOrPostgres = Boolean(startup.params.replication) || startup.params.database === "postgres";
      if (!isPhxRepl || !isReplOrPostgres) {
        log(`[db-router] Rejected port 5434 startup (user=${startup.params.user || ""} db=${startup.params.database || ""})`);
        await clientWriter.write(buildPgErrorPacket("28000", "Port 5434 restricted to phx_repl")).catch(() => {});
        closeBoth();
        return;
      }

      upstreamConn = await vm.connect(LOCAL_HA_PG_PORT);
      if (closed || !replIngressAllowed) { closeBoth(); return; }
      upstreamReader = upstreamConn.readable.getReader();
      upstreamWriter = upstreamConn.writable.getWriter();
      await upstreamWriter.write(startup.rawBytes);
      const rem = clientBuf.takeRemainder();
      if (rem.byteLength > 0) await upstreamWriter.write(rem);

      await pumpBidirectional(
        clientReader,
        clientWriter,
        upstreamReader,
        upstreamWriter,
        () => !closed && replIngressAllowed,
        closeBoth
      );
    } catch {
      closeBoth();
    } finally {
      untrack();
      closeBoth();
    }
  }

  function handleLocalAppConn(vsockConn) {
    if (appTrafficPaused) {
      if (pausedQueue.length >= MAX_PAUSE_QUEUE) {
        void sendErrorAndClose(vsockConn, "57P03", "Database switchover queue full");
        return;
      }
      const entry = { conn: vsockConn, timer: null };
      entry.timer = setTimeout(() => {
        const idx = pausedQueue.indexOf(entry);
        if (idx >= 0) pausedQueue.splice(idx, 1);
        void sendErrorAndClose(vsockConn, "57P03", "Database switchover pause timed out");
      }, PAUSE_QUEUE_TIMEOUT_MS);
      entry.timer.unref?.();
      pausedQueue.push(entry);
      return;
    }

    if (routeTarget === "local") {
      void serveLocalAppWithScram(vsockConn);
      return;
    }

    if (routeTarget === "remote") {
      const localId = typeof getLocalNodeId === "function" ? getLocalNodeId() : "";
      if (!remotePrimaryNodeId || remotePrimaryNodeId === localId || typeof openRemoteAppStream !== "function") {
        // Self-loop blocker + missing remote target guard
        void sendErrorAndClose(vsockConn, "57P03", "Remote database primary unavailable");
        return;
      }
      const sid = openRemoteAppStream(remotePrimaryNodeId, POSTGRES_HA_APP_PORT, vsockConn);
      if (!sid) {
        void sendErrorAndClose(vsockConn, "57P03", "Unable to open stream to primary");
      }
      return;
    }

    if (routeTarget === "external" && typeof openExternalStream === "function") {
      void openExternalStream(vsockConn);
      return;
    }

    void sendErrorAndClose(vsockConn, "57P03", "Database router is fenced");
  }

  function handleInboundMeshStream(_peer, _streamId, targetPort) {
    if (targetPort === POSTGRES_HA_APP_PORT) {
      if (!ensureLocalLeaseForApp()) return null;
      const { sideA, sideB } = createMemoryDuplexPair();
      void serveLocalAppWithScram(sideB);
      return sideA;
    }
    if (targetPort === POSTGRES_HA_REPL_PORT) {
      if (!replIngressAllowed) return null;
      const { sideA, sideB } = createMemoryDuplexPair();
      void serveInboundReplStream(sideB);
      return sideA;
    }
    return null;
  }

  function startLocalListener() {
    if (localListener) return true;
    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm) return false;
    localListener = listenGuestVsock(vm, PG_TUNNEL_LOCAL_PORT, (conn) => handleLocalAppConn(conn));
    startFenceSweep();
    return Boolean(localListener);
  }

  function stopLocalListener() {
    if (localListener) {
      try { localListener.close?.(); } catch {}
      localListener = null;
    }
    stopFenceSweep();
  }

  function setRoute({
    target = "fenced",
    remotePrimary = "",
    dbName = undefined,
    appPassword = undefined,
    allowReplIngress = undefined,
    paused = undefined,
  } = {}) {
    const prevTarget = routeTarget;
    routeTarget = target;
    remotePrimaryNodeId = typeof remotePrimary === "string" ? remotePrimary : "";
    if (dbName !== undefined) clusterDbName = String(dbName || "");
    if (appPassword !== undefined) phxAppPassword = String(appPassword || "");
    if (allowReplIngress !== undefined) {
      const nextRepl = Boolean(allowReplIngress);
      if (!nextRepl && replIngressAllowed) closeAllTracked(activeReplClosers);
      replIngressAllowed = nextRepl;
    }
    if (paused !== undefined) {
      appTrafficPaused = Boolean(paused);
      if (appTrafficPaused) fenceAppPlaneNow();
    }
    if (routeTarget === "fenced" || (prevTarget === "local" && routeTarget !== "local")) {
      fenceAppPlaneNow();
    }
    if (!appTrafficPaused && routeTarget !== "fenced") {
      drainPausedQueue();
    } else if (routeTarget === "fenced" && !appTrafficPaused) {
      rejectPausedQueue("57P03", "Database primary fenced");
    }
  }

  function destroy() {
    routeTarget = "fenced";
    replIngressAllowed = false;
    appTrafficPaused = false;
    phxAppPassword = "";
    fenceAppPlaneNow();
    closeAllTracked(activeReplClosers);
    rejectPausedQueue("57P03", "Database router stopped");
    stopLocalListener();
  }

  return {
    startLocalListener,
    stopLocalListener,
    setRoute,
    fenceAppPlaneNow,
    handleLocalAppConn,
    handleInboundMeshStream,
    getState: () => ({
      routeTarget,
      remotePrimaryNodeId,
      clusterDbName,
      replIngressAllowed,
      appTrafficPaused,
      activeAppCount: activeAppClosers.size,
      activeReplCount: activeReplClosers.size,
      pausedQueueLen: pausedQueue.length,
    }),
    destroy,
  };
}
