// ============================================================================
// WebRTC DataChannel Framing, Atomic AEAD Send Queue, and Bulk Tag-Code Lane
// ============================================================================
// Reuses p2p_protocol.js 16 KiB SCTP chunking, ensures PqcAeadChannel sequence
// allocation is serialized with wire send, and paces bulk tag-code frames.

import {
  ChunkReassembler,
  decodeFrame,
  encodeChunkedFrames,
  sendFramesWithBackpressure,
} from "../../p2p_protocol.js";
import { TAG_CODE_PORT } from "./code_sync_constants.js";
import {
  DC_FRAME_AEAD,
  DC_FRAME_JSON,
  MAX_MESH_AEAD_FRAME_BYTES,
  MAX_MESH_HANDSHAKE_FRAME_BYTES,
  MAX_TAG_CODE_LANE_QUEUE,
  TAG_CODE_LANE_HIGH_WATER,
  TAG_CODE_LANE_LOW_WATER,
  encodeMeshFrame,
  utf8Dec,
  utf8Enc,
} from "./mesh_codec.js";

export function zeroizePeerSession(peer) {
  if (!peer) return;
  const sess = peer.session;
  if (sess) {
    try { sess.i2rKey?.fill?.(0); } catch {}
    try { sess.r2iKey?.fill?.(0); } catch {}
    try { sess.txKey?.fill?.(0); } catch {}
    try { sess.rxKey?.fill?.(0); } catch {}
  }
  peer.session = null;
  peer.pairCookie = "";
}

export function attachMeshDcFramer(dc, onPacket, onError) {
  const reassemblers = new Map();
  let nextSeqId = 1;

  const handleRaw = (raw) => {
    try {
      const frame = decodeFrame(raw);
      if (frame.type !== DC_FRAME_JSON && frame.type !== DC_FRAME_AEAD) {
        throw new Error(`Unexpected mesh DC frame type (${frame.type})`);
      }
      let entry = reassemblers.get(frame.streamId);
      if (!entry) {
        if (reassemblers.size >= 64) {
          throw new Error("Too many concurrent incomplete mesh frames");
        }
        const limit =
          frame.type === DC_FRAME_JSON
            ? MAX_MESH_HANDSHAKE_FRAME_BYTES
            : MAX_MESH_AEAD_FRAME_BYTES;
        entry = {
          type: frame.type,
          reasm: new ChunkReassembler(limit),
        };
        reassemblers.set(frame.streamId, entry);
      } else if (entry.type !== frame.type) {
        reassemblers.delete(frame.streamId);
        throw new Error("Mismatched mesh frame type on stream");
      }
      const full = entry.reasm.push(frame.payload, frame.fin);
      if (!full) return;
      reassemblers.delete(frame.streamId);
      if (entry.type === DC_FRAME_JSON) {
        onPacket({ kind: "json", data: JSON.parse(utf8Dec.decode(full)) });
      } else {
        onPacket({ kind: "aead", bytes: full });
      }
    } catch (err) {
      onError?.(err);
    }
  };

  dc.onmessage = (ev) => handleRaw(ev?.data ?? ev);

  return {
    async sendJson(obj) {
      const bytes = utf8Enc.encode(JSON.stringify(obj));
      const frames = encodeChunkedFrames(DC_FRAME_JSON, nextSeqId++, bytes);
      await sendFramesWithBackpressure(dc, frames);
    },
    async sendAead(aeadBytes) {
      const frames = encodeChunkedFrames(DC_FRAME_AEAD, nextSeqId++, aeadBytes);
      await sendFramesWithBackpressure(dc, frames);
    },
  };
}

// Strictly encrypt INSIDE peer.sendQueue so PqcAeadChannel sequence allocation is atomic with wire send
export function enqueueEncryptedMeshFrame(peer, msgType, streamId, port, payload, entry = null) {
  if (!peer || !peer.channel || !peer.framer || peer.closed) {
    return Promise.resolve(false);
  }
  const plain = encodeMeshFrame(msgType, streamId, port, payload);
  const p = peer.sendQueue.then(async () => {
    if (peer.closed || !peer.channel || !peer.framer) return false;
    if (entry && entry.closed) return false;
    const aead = peer.channel.encrypt(plain);
    await peer.framer.sendAead(aead);
    return true;
  });
  peer.sendQueue = p.catch(() => {});
  return p;
}

export function sendMeshControlFrame(peer, msgType, streamId, port, payload) {
  void enqueueEncryptedMeshFrame(peer, msgType, streamId, port, payload, null).catch(() => {});
}

export function pumpTagCodeLane(peer) {
  if (
    !peer ||
    peer.closed ||
    !peer.channel ||
    !peer.framer ||
    !peer.dc ||
    peer.dc.readyState === "closed" ||
    peer.dc.readyState === "closing"
  ) {
    return;
  }
  const lane = peer.tagCodeLane;
  if (!lane || lane.queue.length === 0 || lane.inFlight >= 1) return;
  const buffered = Number(peer.dc.bufferedAmount) || 0;
  if (buffered > TAG_CODE_LANE_HIGH_WATER) {
    lane.waitingLowWater = true;
    try {
      const curThresh = Number(peer.dc.bufferedAmountLowThreshold) || 0;
      if (curThresh === 0 || curThresh > TAG_CODE_LANE_LOW_WATER) {
        peer.dc.bufferedAmountLowThreshold = TAG_CODE_LANE_LOW_WATER;
      }
    } catch {}
    // Re-read bufferedAmount immediately in case it drained below low-water before threshold armed
    const rechecked = Number(peer.dc.bufferedAmount) || 0;
    if (rechecked > TAG_CODE_LANE_LOW_WATER) {
      return;
    }
  }
  lane.waitingLowWater = false;
  const item = lane.queue.shift();
  lane.inFlight += 1;
  enqueueEncryptedMeshFrame(peer, item.msgType, item.streamId, TAG_CODE_PORT, item.payload, null)
    .then(
      (sent) => item.resolve(sent !== false),
      () => item.resolve(false)
    )
    .finally(() => {
      lane.inFlight = Math.max(0, lane.inFlight - 1);
      if (!peer.closed && lane.queue.length > 0) {
        Promise.resolve().then(() => pumpTagCodeLane(peer));
      }
    });
}

export function enqueueTagCodeBulkFrame(peer, msgType, streamId, payload) {
  if (
    !peer ||
    peer.closed ||
    !peer.channel ||
    !peer.framer ||
    !peer.tagCodeLane ||
    !peer.dc ||
    peer.dc.readyState === "closed" ||
    peer.dc.readyState === "closing"
  ) {
    return Promise.resolve(false);
  }
  if (peer.tagCodeLane.queue.length >= MAX_TAG_CODE_LANE_QUEUE) {
    return Promise.resolve(false);
  }
  return new Promise((resolve) => {
    peer.tagCodeLane.queue.push({ msgType, streamId, payload, resolve });
    pumpTagCodeLane(peer);
  });
}
