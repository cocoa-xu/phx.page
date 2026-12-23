// ============================================================================
// Encrypted Mesh DB HA Control & Snapshot Frame Dispatcher (0x30..0x34)
// ============================================================================
// Decouples Database HA control/telemetry/snapshot frames from mesh_transport.js
// to preserve small-file modularity and clean layer boundaries.

import {
  MESH_MSG_DB_STATUS,
  MESH_MSG_DB_REPL_SECRET,
  MESH_MSG_SQLITE_SNAP_REQ,
  MESH_MSG_SQLITE_SNAP_CHUNK,
  MESH_MSG_DB_EXTERNAL_SECRET,
  encodeMeshFrame,
  utf8Dec,
  utf8Enc,
} from "./mesh_codec.js";

const MAX_DB_JSON_BYTES = 16 * 1024;

export function isDbMeshMsgType(msgType) {
  return msgType >= MESH_MSG_DB_STATUS && msgType <= MESH_MSG_DB_EXTERNAL_SECRET;
}

export function createMeshDbDispatcher({
  sendMeshControlFrame,
  sendBulkPlainFrame = null,
  isBulkReady = null,
  getPeers,
  onDbFrame = null,
} = {}) {
  let frameHandler = typeof onDbFrame === "function" ? onDbFrame : null;

  function setHandler(fn) {
    frameHandler = typeof fn === "function" ? fn : null;
  }

  function handleFrame(peer, { msgType, streamId, port, payload }) {
    if (!isDbMeshMsgType(msgType) || !frameHandler) return false;
    const isBinaryChunk = msgType === MESH_MSG_SQLITE_SNAP_CHUNK;
    if (isBinaryChunk) {
      try {
        frameHandler({
          peerId: peer.nodeId,
          peerRole: peer.session?.peerCert?.role || "web",
          msgType,
          streamId,
          port,
          payload,
        });
      } catch {}
      return true;
    }
    if (!payload || payload.byteLength > MAX_DB_JSON_BYTES) return true;
    let data;
    try {
      data = JSON.parse(utf8Dec.decode(payload));
    } catch {
      return true;
    }
    if (!data || typeof data !== "object") return true;
    try {
      frameHandler({
        peerId: peer.nodeId,
        peerRole: peer.session?.peerCert?.role || "web",
        msgType,
        streamId,
        port,
        data,
      });
    } catch {}
    return true;
  }

  function sendDbJson(peer, msgType, obj) {
    if (!peer || peer.closed || !peer.channel) return false;
    const bytes = utf8Enc.encode(JSON.stringify(obj));
    if (bytes.byteLength > MAX_DB_JSON_BYTES) return false;
    sendMeshControlFrame(peer, msgType, 0, 0, bytes);
    return true;
  }

  function broadcastDbJson(msgType, obj) {
    const peers = typeof getPeers === "function" ? getPeers() : null;
    if (!peers) return 0;
    let count = 0;
    for (const peer of peers.values()) {
      if (peer.closed || (peer.pqcState !== "pqc_ready" && peer.pqcState !== "beam_linked")) continue;
      if (sendDbJson(peer, msgType, obj)) count += 1;
    }
    return count;
  }

  async function sendDbBulkChunk(peer, streamId, payloadBytes) {
    if (!peer || peer.closed || !peer.channel) return false;
    const plain = encodeMeshFrame(MESH_MSG_SQLITE_SNAP_CHUNK, streamId >>> 0, 0, payloadBytes);
    if (typeof isBulkReady === "function" && isBulkReady(peer) && typeof sendBulkPlainFrame === "function") {
      return await sendBulkPlainFrame(peer, plain);
    }
    sendMeshControlFrame(peer, MESH_MSG_SQLITE_SNAP_CHUNK, streamId >>> 0, 0, payloadBytes);
    return true;
  }

  return {
    setHandler,
    handleFrame,
    sendDbJson,
    broadcastDbJson,
    sendDbBulkChunk,
  };
}
