// ============================================================================
// Guest AF_VSOCK / TCP Relay Bridge & Multiplexed Mesh Stream Lifecycle
// ============================================================================
// Manages local guest relay port allocation (19101..19132), serialized vsock
// relay start/stop via enqueuePortOp, and bidirectional stream bridging over
// authenticated PQC mesh links with strict least-privilege port enforcement.

import {
  MAX_MESH_CHUNK_BYTES,
  MAX_STREAMS_PER_PEER,
  MAX_STREAM_WRITE_QUEUE_BYTES,
  MESH_MSG_CLOSE,
  MESH_MSG_DATA,
  MESH_MSG_OPEN,
  MESH_MSG_OPEN_ERR,
  MESH_MSG_OPEN_OK,
  MESH_RELAY_PORT_MAX,
  MESH_RELAY_PORT_MIN,
  STREAM_OPEN_TIMEOUT_MS,
  isMeshPortAllowedForPeer,
  isValidRelayPort,
} from "./mesh_codec.js";

export function listenGuestVsock(vm, port, onConn) {
  if (!vm) return null;
  const listenFn =
    typeof vm?.vsock?.listen === "function"
      ? vm.vsock.listen.bind(vm.vsock)
      : typeof vm?.listen === "function"
        ? vm.listen.bind(vm)
        : null;
  if (!listenFn) return null;
  return listenFn(port, onConn);
}

export function createMeshRelayBridge({
  getVm,
  getMyRole,
  isLocalPgShared,
  isPeerCertExpired,
  getPeer,
  onPeerCertExpired,
  enqueueEncryptedMeshFrame,
  sendMeshControlFrame,
  log,
}) {
  // allocated local guest relay ports (19101..19132) -> peerNodeId
  const portToPeer = new Map();
  // Per-port relay start/stop serialization (prevents stale stop killing a new relay)
  const portOpQueues = new Map();

  function enqueuePortOp(port, fn) {
    const prev = portOpQueues.get(port) || Promise.resolve();
    const next = prev.catch(() => {}).then(fn);
    portOpQueues.set(port, next);
    const cleanup = () => {
      if (portOpQueues.get(port) === next) portOpQueues.delete(port);
    };
    next.then(cleanup, cleanup);
    return next;
  }

  function allocateRelayPort(peerNodeId) {
    for (const [port, owner] of portToPeer.entries()) {
      if (owner === peerNodeId) return port;
    }
    for (let p = MESH_RELAY_PORT_MIN; p <= MESH_RELAY_PORT_MAX; p += 1) {
      if (!portToPeer.has(p)) {
        portToPeer.set(p, peerNodeId);
        return p;
      }
    }
    return null;
  }

  function releaseRelayPort(peerNodeId) {
    for (const [port, owner] of portToPeer.entries()) {
      if (owner === peerNodeId) {
        portToPeer.delete(port);
        return port;
      }
    }
    return null;
  }

  function clearRelayPorts() {
    portToPeer.clear();
  }

  async function startGuestVsockRelay(vm, port) {
    if (!isValidRelayPort(port)) {
      throw new Error("Invalid mesh relay port");
    }
    if (!vm || typeof vm.exec !== "function") return;
    const hexPort = port.toString(16).toUpperCase().padStart(4, "0");
    return await enqueuePortOp(port, async () => {
      const cmd = [
        `PIDFILE=/tmp/mesh_relay_${port}.pid`,
        `if [ -f "$PIDFILE" ]; then`,
        `  OLDPID=$(cat "$PIDFILE" 2>/dev/null || true)`,
        `  case "$OLDPID" in ''|*[!0-9]*) ;; *) kill "$OLDPID" 2>/dev/null || true; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$OLDPID" 2>/dev/null || break; sleep 0.03; done ;; esac`,
        `  rm -f "$PIDFILE"`,
        `fi`,
        `setsid /opt/phx/bin/llm-vsock-relay ${port} ${port} </dev/null >/tmp/mesh_relay_${port}.log 2>&1 &`,
        `PID=$!`,
        `echo "$PID" > "$PIDFILE"`,
        `READY=0`,
        `for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do`,
        `  kill -0 "$PID" 2>/dev/null || break`,
        `  if grep -q "0100007F:${hexPort} 00000000:0000 0A" /proc/net/tcp 2>/dev/null; then READY=1; break; fi`,
        `  sleep 0.04`,
        `done`,
        `[ "$READY" = "1" ]`,
      ].join("\n");
      const res = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 10_000 });
      if (res && typeof res.exitCode === "number" && res.exitCode !== 0) {
        throw new Error(`Guest relay ${port} failed (exit ${res.exitCode} ${res.stderr || ""})`);
      }
    });
  }

  async function stopGuestVsockRelay(vm, port) {
    if (!isValidRelayPort(port)) {
      return;
    }
    if (!vm || typeof vm.exec !== "function") return;
    return await enqueuePortOp(port, async () => {
      const cmd = [
        `PIDFILE=/tmp/mesh_relay_${port}.pid`,
        `if [ -f "$PIDFILE" ]; then`,
        `  OLDPID=$(cat "$PIDFILE" 2>/dev/null || true)`,
        `  case "$OLDPID" in ''|*[!0-9]*) ;; *) kill "$OLDPID" 2>/dev/null || true; for i in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$OLDPID" 2>/dev/null || break; sleep 0.03; done ;; esac`,
        `  rm -f "$PIDFILE"`,
        `fi`,
      ].join("\n");
      await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 5000 }).catch(() => {});
    });
  }

  function closeStreamEntry(peer, streamId, { notifyRemote = false, gracefulDrain = false } = {}) {
    const entry = peer.streams.get(streamId);
    if (!entry) return;
    if (entry.openTimer) {
      clearTimeout(entry.openTimer);
      entry.openTimer = null;
    }
    if (gracefulDrain && !entry.closed && !entry.pending) {
      entry.remoteClosed = true;
      peer.streams.delete(streamId);
      try { entry.reader?.cancel?.().catch(() => {}); } catch {}
      entry.writeQueue
        .catch(() => {})
        .finally(() => {
          entry.closed = true;
          try { entry.writer?.close?.().catch(() => {}); } catch {}
          try { entry.conn?.close?.(); } catch {}
        });
      return;
    }
    peer.streams.delete(streamId);
    entry.closed = true;
    try { entry.reader?.cancel?.().catch(() => {}); } catch {}
    try { entry.writer?.close?.().catch(() => {}); } catch {}
    try { entry.conn?.close?.(); } catch {}
    if (notifyRemote) {
      sendMeshControlFrame(peer, MESH_MSG_CLOSE, streamId, 0, null);
    }
  }

  function closeStreamsMatching(peer, predicate, opts = { notifyRemote: true, gracefulDrain: false }) {
    if (!peer || peer.closed) return;
    for (const [sid, entry] of Array.from(peer.streams.entries())) {
      if (predicate(entry)) {
        closeStreamEntry(peer, sid, opts);
      }
    }
  }

  async function pumpConnToMesh(peer, streamId, entry) {
    try {
      while (!peer.closed && !entry.closed && !entry.remoteClosed) {
        const { value, done } = await entry.reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
        for (let off = 0; off < bytes.byteLength; off += MAX_MESH_CHUNK_BYTES) {
          if (peer.closed || entry.closed || entry.remoteClosed) break;
          const chunk = bytes.subarray(off, Math.min(bytes.byteLength, off + MAX_MESH_CHUNK_BYTES));
          await enqueueEncryptedMeshFrame(peer, MESH_MSG_DATA, streamId, 0, chunk, entry);
        }
      }
    } catch {
    } finally {
      if (!entry.remoteClosed) {
        closeStreamEntry(peer, streamId, { notifyRemote: true });
      }
    }
  }

  function handleOutboundVsockStream(peer, targetPort, vsockConn) {
    if (peer.closed || !peer.channel || peer.pqcState === "closed" || isPeerCertExpired(peer)) {
      try { vsockConn.close?.(); } catch {}
      return;
    }
    if (peer.streams.size >= MAX_STREAMS_PER_PEER) {
      try { vsockConn.close?.(); } catch {}
      return;
    }
    const streamId = peer.nextStreamId;
    peer.nextStreamId = ((peer.nextStreamId + 2) >>> 0) || (peer.isInitiator ? 1 : 2);
    const entry = {
      streamId,
      targetPort,
      direction: "outbound",
      conn: vsockConn,
      reader: vsockConn.readable.getReader(),
      writer: vsockConn.writable.getWriter(),
      writeQueue: Promise.resolve(),
      queuedBytes: 0,
      pending: false,
      opened: false,
      closed: false,
      remoteClosed: false,
      openTimer: null,
    };
    entry.openTimer = setTimeout(() => {
      entry.openTimer = null;
      if (!entry.opened && !entry.closed) {
        closeStreamEntry(peer, streamId, { notifyRemote: true });
      }
    }, STREAM_OPEN_TIMEOUT_MS);
    entry.openTimer.unref?.();

    peer.streams.set(streamId, entry);
    sendMeshControlFrame(peer, MESH_MSG_OPEN, streamId, targetPort, null);
  }

  async function handleInboundOpen(peer, streamId, targetPort) {
    if (isPeerCertExpired(peer)) {
      onPeerCertExpired(peer);
      return;
    }
    const expectedRemoteParity = peer.isInitiator ? 0 : 1;
    if (
      !Number.isInteger(streamId) ||
      streamId <= 0 ||
      (streamId & 1) !== expectedRemoteParity ||
      peer.streams.has(streamId)
    ) {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    if (peer.streams.size >= MAX_STREAMS_PER_PEER) {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    if (
      !isMeshPortAllowedForPeer(getMyRole(), peer.session?.peerCert, targetPort, {
        localPgShared: Boolean(isLocalPgShared()),
      })
    ) {
      log(`[cluster-mesh] Blocked disallowed port ${targetPort} from peer ${peer.nodeId}`);
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }
    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm || typeof vm.connect !== "function") {
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }

    // Synchronously reserve stream slot BEFORE awaiting vm.connect (prevents TOCTOU cap bypass & collisions)
    const entry = {
      streamId,
      targetPort,
      direction: "inbound",
      conn: null,
      reader: null,
      writer: null,
      writeQueue: Promise.resolve(),
      queuedBytes: 0,
      pending: true,
      opened: false,
      closed: false,
      remoteClosed: false,
      openTimer: null,
    };
    peer.streams.set(streamId, entry);

    let sock;
    try {
      sock = await vm.connect(targetPort);
    } catch {
      if (peer.streams.get(streamId) === entry) peer.streams.delete(streamId);
      entry.closed = true;
      sendMeshControlFrame(peer, MESH_MSG_OPEN_ERR, streamId, targetPort, null);
      return;
    }

    if (
      peer.closed ||
      entry.closed ||
      getPeer(peer.nodeId) !== peer ||
      peer.streams.get(streamId) !== entry
    ) {
      try { sock.close?.(); } catch {}
      if (peer.streams.get(streamId) === entry) peer.streams.delete(streamId);
      return;
    }

    entry.conn = sock;
    entry.reader = sock.readable.getReader();
    entry.writer = sock.writable.getWriter();
    entry.pending = false;
    entry.opened = true;
    sendMeshControlFrame(peer, MESH_MSG_OPEN_OK, streamId, targetPort, null);
    void pumpConnToMesh(peer, streamId, entry);
  }

  function handleStreamFrame(peer, { msgType, streamId, port, payload }) {
    if (msgType === MESH_MSG_OPEN) {
      void handleInboundOpen(peer, streamId, port);
      return true;
    }
    if (msgType === MESH_MSG_OPEN_OK) {
      const expectedLocalParity = peer.isInitiator ? 1 : 0;
      if ((streamId & 1) !== expectedLocalParity) return true;
      const entry = peer.streams.get(streamId);
      if (!entry || entry.closed || entry.pending || entry.opened) return true;
      if (entry.openTimer) {
        clearTimeout(entry.openTimer);
        entry.openTimer = null;
      }
      entry.opened = true;
      void pumpConnToMesh(peer, streamId, entry);
      return true;
    }
    if (msgType === MESH_MSG_OPEN_ERR) {
      closeStreamEntry(peer, streamId, { notifyRemote: false, gracefulDrain: false });
      return true;
    }
    if (msgType === MESH_MSG_CLOSE) {
      closeStreamEntry(peer, streamId, { notifyRemote: false, gracefulDrain: true });
      return true;
    }
    if (msgType === MESH_MSG_DATA) {
      const entry = peer.streams.get(streamId);
      if (!entry || entry.closed || entry.pending || entry.remoteClosed) return true;
      if (entry.queuedBytes + payload.byteLength > MAX_STREAM_WRITE_QUEUE_BYTES) {
        log(`[cluster-mesh] Stream ${streamId} write buffer exceeded limit; closing stream`);
        closeStreamEntry(peer, streamId, { notifyRemote: true });
        return true;
      }
      const chunkCopy = new Uint8Array(payload.byteLength);
      chunkCopy.set(payload);
      entry.queuedBytes += chunkCopy.byteLength;
      entry.writeQueue = entry.writeQueue
        .then(() => {
          if (peer.closed || entry.closed) return;
          return entry.writer.write(chunkCopy);
        })
        .catch(() => {
          closeStreamEntry(peer, streamId, { notifyRemote: true });
        })
        .finally(() => {
          entry.queuedBytes = Math.max(0, entry.queuedBytes - chunkCopy.byteLength);
        });
      return true;
    }
    return false;
  }

  return {
    enqueuePortOp,
    allocateRelayPort,
    releaseRelayPort,
    clearRelayPorts,
    startGuestVsockRelay,
    stopGuestVsockRelay,
    closeStreamEntry,
    closeStreamsMatching,
    handleOutboundVsockStream,
    handleStreamFrame,
  };
}
