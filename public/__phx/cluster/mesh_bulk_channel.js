// ============================================================================
// Dedicated Ordered Bulk DataChannel ("mesh-bulk") with Independent PQC AEAD
// ============================================================================
// Gives PG17 pg_basebackup / WAL streaming / SQLite snapshots their own WebRTC
// DataChannel, independent PqcAeadChannel sequence space (derived via HKDF),
// and backpressure-awaited FIFO send queue so bulk bytes never block OLTP,
// BEAM heartbeats, or DB lease/fencing control frames.

import { attachMeshDcFramer } from "./mesh_dc_framer.js";

export const BULK_DC_LABEL = "mesh-bulk";
const BULK_HIGH_WATER_BYTES = 256 * 1024;
const BULK_LOW_WATER_BYTES = 64 * 1024;
const BULK_QUEUE_MAX = 256;

export function createMeshBulkManager({ onPeerBulkPlainFrame, log = () => {} } = {}) {
  function initPeerBulkState(peer) {
    if (!peer.bulk) {
      peer.bulk = {
        dc: null,
        framer: null,
        channel: null,
        sendQueue: Promise.resolve(),
        queuedCount: 0,
        lowWaterWaiters: [],
        closed: false,
      };
    }
    return peer.bulk;
  }

  function ensureBulkCipher(peer) {
    const b = initPeerBulkState(peer);
    if (!b.channel && peer.channel && typeof peer.channel.deriveSubChannel === "function") {
      b.channel = peer.channel.deriveSubChannel(BULK_DC_LABEL);
    }
    return b.channel;
  }

  function flushWaiters(b, ok) {
    const list = b.lowWaterWaiters.splice(0);
    for (const fn of list) {
      try { fn(ok); } catch {}
    }
  }

  function waitBulkLowWater(peer, b) {
    const dc = b.dc;
    if (!dc || dc.readyState !== "open" || peer.closed || b.closed) return Promise.resolve(false);
    if ((Number(dc.bufferedAmount) || 0) <= BULK_HIGH_WATER_BYTES) return Promise.resolve(true);
    return new Promise((resolve) => {
      b.lowWaterWaiters.push(resolve);
      try { dc.bufferedAmountLowThreshold = BULK_LOW_WATER_BYTES; } catch {}
      if ((Number(dc.bufferedAmount) || 0) <= BULK_LOW_WATER_BYTES) {
        flushWaiters(b, true);
      }
    });
  }

  function attachBulkDc(peer, dc) {
    if (!peer || peer.closed || !dc) return;
    const b = initPeerBulkState(peer);
    if (b.dc && b.dc !== dc) {
      try { b.dc.close(); } catch {}
    }
    b.dc = dc;
    b.closed = false;
    try { dc.binaryType = "arraybuffer"; } catch {}
    try { dc.bufferedAmountLowThreshold = BULK_LOW_WATER_BYTES; } catch {}

    const onLow = () => flushWaiters(b, true);
    if (typeof dc.addEventListener === "function") {
      dc.addEventListener("bufferedamountlow", onLow);
      b._onLow = onLow;
    } else {
      dc.onbufferedamountlow = onLow;
    }

    b.framer = attachMeshDcFramer(
      dc,
      (packet) => {
        if (peer.closed || b.closed || b.dc !== dc) return;
        if (packet.kind !== "aead") {
          log(`[cluster-mesh] Unexpected non-AEAD packet on bulk channel for ${peer.nodeId}`);
          teardownBulkForPeer(peer);
          return;
        }
        const cipher = ensureBulkCipher(peer);
        if (!cipher) {
          log(`[cluster-mesh] Received bulk AEAD frame before PQC handshake for ${peer.nodeId}`);
          teardownBulkForPeer(peer);
          return;
        }
        let plain;
        try {
          plain = cipher.decrypt(packet.bytes);
        } catch {
          log(`[cluster-mesh] Bulk AEAD decrypt failed for ${peer.nodeId}`);
          teardownBulkForPeer(peer);
          return;
        }
        try {
          onPeerBulkPlainFrame?.(peer, plain);
        } catch {}
      },
      (err) => {
        log(`[cluster-mesh] Bulk framer error for ${peer.nodeId} (${err?.message || err})`);
        teardownBulkForPeer(peer);
      }
    );

    dc.onclose = () => {
      if (b.dc === dc) {
        b.dc = null;
        b.framer = null;
        flushWaiters(b, false);
      }
    };
    dc.onerror = () => {
      if (b.dc === dc) flushWaiters(b, false);
    };
  }

  function createInitiatorBulkDc(peer, pc) {
    if (!peer || !pc || typeof pc.createDataChannel !== "function") return null;
    try {
      const dc = pc.createDataChannel(BULK_DC_LABEL, { ordered: true });
      attachBulkDc(peer, dc);
      return dc;
    } catch {
      return null;
    }
  }

  function isBulkReady(peer) {
    const b = peer?.bulk;
    return Boolean(
      b && !b.closed && b.dc && b.framer && b.dc.readyState === "open" && ensureBulkCipher(peer)
    );
  }

  function sendBulkPlainFrame(peer, plainBytes) {
    const b = peer?.bulk;
    if (!b || b.closed || peer.closed || !b.dc || !b.framer || b.dc.readyState !== "open") {
      return Promise.resolve(false);
    }
    const cipher = ensureBulkCipher(peer);
    if (!cipher || b.queuedCount >= BULK_QUEUE_MAX) {
      return Promise.resolve(false);
    }
    b.queuedCount += 1;
    const op = b.sendQueue
      .catch(() => false)
      .then(async () => {
        b.queuedCount = Math.max(0, b.queuedCount - 1);
        if (peer.closed || b.closed || !b.dc || !b.framer || b.dc.readyState !== "open") return false;
        const ok = await waitBulkLowWater(peer, b);
        if (!ok || peer.closed || b.closed || !b.dc || !b.framer || b.dc.readyState !== "open") return false;
        try {
          const encrypted = cipher.encrypt(plainBytes);
          await b.framer.sendAead(encrypted);
          return true;
        } catch {
          return false;
        }
      });
    b.sendQueue = op;
    return op;
  }

  function teardownBulkForPeer(peer) {
    const b = peer?.bulk;
    if (!b) return;
    b.closed = true;
    flushWaiters(b, false);
    if (b.dc) {
      try {
        if (b._onLow && typeof b.dc.removeEventListener === "function") {
          b.dc.removeEventListener("bufferedamountlow", b._onLow);
        }
        b.dc.onopen = null;
        b.dc.onmessage = null;
        b.dc.onclose = null;
        b.dc.onerror = null;
        b.dc.close();
      } catch {}
      b.dc = null;
    }
    b.framer = null;
    try { b.channel?.destroy?.(); } catch {}
    b.channel = null;
    b.queuedCount = 0;
  }

  return {
    initPeerBulkState,
    ensureBulkCipher,
    attachBulkDc,
    createInitiatorBulkDc,
    isBulkReady,
    sendBulkPlainFrame,
    teardownBulkForPeer,
  };
}
