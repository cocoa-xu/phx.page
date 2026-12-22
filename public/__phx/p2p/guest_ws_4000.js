// Guest Port-4000 WebSocket Tunnel over Dedicated Per-WebSocket WebRTC DataChannels

import {
  SHARE_TARGET_PORT,
  WS_OP,
  MAX_WS_PER_PEER,
  MAX_HTTP_HEAD_BYTES,
  MAX_WS_FRAME_BYTES,
  MAX_WS_MSG_BYTES,
  encodeWsChunks,
  encodeWsCloseChunk,
  decodeWsClosePayload,
  createWsFrameReassembler,
  sendWithBackpressure,
  sendFramesWithBackpressure,
  isValidHttpHeaderValue,
  validateWsProtocols,
  validateSharePath,
  concatUint8Arrays,
} from "../../p2p_protocol.js";
import { CRLF2, latin1Enc, latin1Dec, StreamBuffer } from "../shared/http1_wire.js";
import { encodeClientWsFrame, readServerWsFrame } from "../shared/ws_wire.js";

export const WS_CHANNEL_LABEL_RE = /^ws:[A-Za-z0-9_-]{1,32}$/;

const WS_OPEN_HANDSHAKE_TIMEOUT_MS = 5000;
const MAX_WS_OPEN_JSON_BYTES = 16 * 1024;
const MAX_WS_PENDING_WRITE_BYTES = 8 * 1024 * 1024;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export function handleViewerWsChannel(peer, dc, { resolveVm }) {
  dc.binaryType = "arraybuffer";

  if (peer.activeWsChannels.size >= MAX_WS_PER_PEER) {
    const rejectWhenOpen = () => {
      try {
        dc.send(
          JSON.stringify({
            type: "ws-close",
            code: 1013,
            reason: "Too many concurrent WebSockets",
          })
        );
      } catch {}
      try { dc.close(); } catch {}
    };
    if (dc.readyState === "open") rejectWhenOpen();
    else dc.onopen = rejectWhenOpen;
    return;
  }

  peer.activeWsChannels.add(dc);

  let closed = false;
  let opened = false;
  let wsOpenedSent = false;
  let sock = null;
  let writer = null;
  let reader = null;
  let writeChain = Promise.resolve();
  let pendingWriteBytes = 0;
  const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_WS_FRAME_BYTES });

  let handshakeTimer = setTimeout(() => {
    if (!opened && !closed) {
      sendWsCloseJson(1008, "WebSocket open handshake timeout");
      teardown();
    }
  }, WS_OPEN_HANDSHAKE_TIMEOUT_MS);

  function sendWsCloseJson(code, reason) {
    if (dc.readyState !== "open") return;
    try {
      dc.send(JSON.stringify({ type: "ws-close", code, reason }));
    } catch {}
  }

  function teardown() {
    if (closed) return;
    closed = true;
    pendingWriteBytes = 0;
    if (handshakeTimer) {
      clearTimeout(handshakeTimer);
      handshakeTimer = null;
    }
    peer.activeWsChannels.delete(dc);
    peer.activeGuestCleanups.delete(teardown);
    reassembler.reset();
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel().catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    try { sock?.close(); } catch {}
    try { dc.close(); } catch {}
  }

  function enqueueViewerGuestWrite(wireFrame, closeAfter = false) {
    if (closed || !writer) return;
    const frameBytes = wireFrame.byteLength;
    if (pendingWriteBytes + frameBytes > MAX_WS_PENDING_WRITE_BYTES) {
      if (dc.readyState === "open") {
        try {
          dc.send(encodeWsCloseChunk(1009, "WebSocket write queue exceeded 8 MiB limit"));
        } catch {}
      }
      teardown();
      return;
    }
    pendingWriteBytes += frameBytes;
    writeChain = writeChain
      .then(() => {
        if (!closed && writer) return writer.write(wireFrame);
      })
      .catch(() => {
        if (!closeAfter) teardown();
      })
      .finally(() => {
        pendingWriteBytes = Math.max(0, pendingWriteBytes - frameBytes);
        if (closeAfter) teardown();
      });
  }

  peer.activeGuestCleanups.add(teardown);

  dc.onclose = () => teardown();
  dc.onerror = () => teardown();

  dc.onmessage = (ev) => {
    if (closed || peer.closed) return;

    // 1. First message must be JSON { type: "ws-open", path, protocols }
    if (!opened) {
      if (typeof ev.data !== "string") {
        sendWsCloseJson(1008, "Expected ws-open handshake JSON");
        teardown();
        return;
      }
      if (
        ev.data.length > MAX_WS_OPEN_JSON_BYTES ||
        utf8Enc.encode(ev.data).byteLength > MAX_WS_OPEN_JSON_BYTES
      ) {
        sendWsCloseJson(1009, "ws-open handshake exceeds 16 KiB limit");
        teardown();
        return;
      }
      let openMsg;
      try {
        openMsg = JSON.parse(ev.data);
      } catch {
        sendWsCloseJson(1008, "Invalid ws-open JSON");
        teardown();
        return;
      }
      if (!openMsg || openMsg.type !== "ws-open") {
        sendWsCloseJson(1008, "Expected ws-open message");
        teardown();
        return;
      }
      const pathCheck = validateSharePath(openMsg.path);
      if (!pathCheck.ok) {
        sendWsCloseJson(1008, `Forbidden: ${pathCheck.reason}`);
        teardown();
        return;
      }
      const validProtos = validateWsProtocols(openMsg.protocols);
      if (validProtos === null) {
        sendWsCloseJson(1008, "Invalid WebSocket protocol");
        teardown();
        return;
      }
      const activeVm = resolveVm();
      if (!activeVm) {
        sendWsCloseJson(1006, "Host Phoenix VM is not running");
        teardown();
        return;
      }

      opened = true;
      if (handshakeTimer) {
        clearTimeout(handshakeTimer);
        handshakeTimer = null;
      }

      void openGuestWs4000(activeVm, pathCheck.path, validProtos);
      return;
    }

    // 2. Subsequent messages are binary WS chunks [opcode|FIN:u8, ...payload]
    if (typeof ev.data === "string") {
      teardown();
      return;
    }

    let assembled;
    try {
      assembled = reassembler.push(ev.data);
    } catch (err) {
      const code = typeof err?.wsCode === "number" ? err.wsCode : 1002;
      if (dc.readyState === "open") {
        try { dc.send(encodeWsCloseChunk(code, String(err?.message || err))); } catch {}
      }
      teardown();
      return;
    }
    if (!assembled) return;

    if (assembled.payload.byteLength > MAX_WS_FRAME_BYTES && assembled.opcode !== WS_OP.CLOSE) {
      if (dc.readyState === "open") {
        try { dc.send(encodeWsCloseChunk(1009, "WebSocket frame exceeds 16 MiB limit")); } catch {}
      }
      teardown();
      return;
    }

    if (!writer) return;
    if (assembled.opcode === WS_OP.TEXT || assembled.opcode === WS_OP.BINARY) {
      const wireFrame = encodeClientWsFrame(assembled.opcode, assembled.payload);
      enqueueViewerGuestWrite(wireFrame, false);
    } else if (assembled.opcode === WS_OP.CLOSE) {
      const { code, reason } = decodeWsClosePayload(assembled.payload);
      const rBytes = utf8Enc.encode(reason).subarray(0, 123);
      const closePayload = new Uint8Array(2 + rBytes.length);
      closePayload[0] = (code >>> 8) & 0xff;
      closePayload[1] = code & 0xff;
      closePayload.set(rBytes, 2);
      enqueueViewerGuestWrite(encodeClientWsFrame(0x8, closePayload), true);
    }
  };

  async function openGuestWs4000(activeVm, path, validProtos) {
    try {
      // Hardcoded port 4000 ONLY
      sock = await activeVm.connect(SHARE_TARGET_PORT);
      if (closed || peer.closed) {
        teardown();
        return;
      }
      writer = sock.writable.getWriter();
      reader = sock.readable.getReader();
      const sb = new StreamBuffer(reader);

      const keyBytes = new Uint8Array(16);
      crypto.getRandomValues(keyBytes);
      const wsKey = btoa(String.fromCharCode(...keyBytes));
      const hostHeader = `127.0.0.1:${SHARE_TARGET_PORT}`;

      let req =
        `GET ${path} HTTP/1.1\r\n` +
        `Host: ${hostHeader}\r\n` +
        `Origin: http://${hostHeader}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        `Sec-WebSocket-Version: 13\r\n`;
      if (validProtos.length) {
        req += `Sec-WebSocket-Protocol: ${validProtos.join(", ")}\r\n`;
      }
      const cookieStr = peer.cookieJar.headerValue();
      if (cookieStr && isValidHttpHeaderValue(cookieStr)) {
        req += `Cookie: ${cookieStr}\r\n`;
      }
      req += "\r\n";

      await writer.write(latin1Enc(req));

      const rawHead = await sb.readUntil(CRLF2, MAX_HTTP_HEAD_BYTES);
      if (!rawHead) throw new Error("EOF during guest WebSocket handshake");
      const lines = latin1Dec(rawHead).split("\r\n");
      if (!lines[0] || !lines[0].includes(" 101 ")) {
        throw new Error(`Guest WebSocket upgrade rejected: ${lines[0] || "invalid"}`);
      }

      let selectedProtocol = "";
      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(":");
        if (idx <= 0) continue;
        const k = lines[i].slice(0, idx).trim().toLowerCase();
        const v = lines[i].slice(idx + 1).trim();
        if (k === "sec-websocket-protocol") selectedProtocol = v;
        if (k === "set-cookie") peer.cookieJar.ingestSetCookie(v);
      }

      if (closed || dc.readyState !== "open") {
        teardown();
        return;
      }
      dc.send(JSON.stringify({ type: "ws-opened", protocol: selectedProtocol }));
      wsOpenedSent = true;

      let fragOpcode = null;
      let fragChunks = [];
      let fragBytes = 0;

      while (!closed) {
        const frame = await readServerWsFrame(sb, MAX_WS_FRAME_BYTES);
        if (!frame) {
          if (dc.readyState === "open") {
            await sendWithBackpressure(dc, encodeWsCloseChunk(1006, "Guest EOF")).catch(() => {});
          }
          teardown();
          break;
        }
        if (frame.opcode === 0x9) {
          // Ping -> Pong
          const pong = encodeClientWsFrame(0xA, frame.payload);
          writeChain = writeChain.then(() => {
            if (!closed && writer) return writer.write(pong);
          }).catch(() => {});
          continue;
        }
        if (frame.opcode === 0xA) continue;
        if (frame.opcode === 0x8) {
          let code = 1000;
          let reason = "";
          if (frame.payload.length >= 2) {
            code = (frame.payload[0] << 8) | frame.payload[1];
            reason = utf8Dec.decode(frame.payload.subarray(2));
          }
          const echoClose = encodeClientWsFrame(0x8, frame.payload.subarray(0, 2));
          writeChain = writeChain.then(() => {
            if (!closed && writer) return writer.write(echoClose);
          }).catch(() => {});
          if (dc.readyState === "open") {
            await sendWithBackpressure(dc, encodeWsCloseChunk(code, reason)).catch(() => {});
          }
          teardown();
          break;
        }

        if (frame.opcode === 0x1 || frame.opcode === 0x2) {
          if (frame.fin) {
            const chunks = encodeWsChunks(frame.opcode, frame.payload);
            await sendFramesWithBackpressure(dc, chunks);
          } else {
            fragOpcode = frame.opcode;
            fragChunks = [frame.payload];
            fragBytes = frame.payload.byteLength;
            if (fragBytes > MAX_WS_MSG_BYTES) {
              const err = new Error(`WebSocket message exceeds ${MAX_WS_MSG_BYTES} bytes`);
              err.wsCode = 1009;
              throw err;
            }
          }
        } else if (frame.opcode === 0x0 && fragOpcode !== null) {
          fragBytes += frame.payload.byteLength;
          if (fragBytes > MAX_WS_MSG_BYTES) {
            const err = new Error(`WebSocket message exceeds ${MAX_WS_MSG_BYTES} bytes`);
            err.wsCode = 1009;
            throw err;
          }
          fragChunks.push(frame.payload);
          if (frame.fin) {
            const full = concatUint8Arrays(fragChunks, fragBytes);
            const op = fragOpcode;
            fragOpcode = null;
            fragChunks = [];
            fragBytes = 0;
            const chunks = encodeWsChunks(op, full);
            await sendFramesWithBackpressure(dc, chunks);
          }
        }
      }
    } catch (err) {
      const closeCode = typeof err?.wsCode === "number" ? err.wsCode : 1006;
      const reason = String(err?.message || err);
      if (!closed && closeCode === 1009 && writer) {
        const cp = new Uint8Array([(1009 >>> 8) & 0xff, 1009 & 0xff]);
        await writer.write(encodeClientWsFrame(0x8, cp)).catch(() => {});
      }
      if (!closed && dc.readyState === "open") {
        try {
          if (!wsOpenedSent) sendWsCloseJson(closeCode, reason);
          else dc.send(encodeWsCloseChunk(closeCode, reason));
        } catch {}
      }
      teardown();
    }
  }
}
