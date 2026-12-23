// Viewer DataChannel Protocol Framing, Auth/BYE Control, HTTP/WS Multiplexing, and Stats

import {
  MSG,
  WS_OP,
  MAX_HTTP_HEAD_BYTES,
  MAX_HTTP_RES_BODY_BYTES,
  MAX_WS_MSG_BYTES,
  NONCE_HEX_RE,
  randomHex,
  extractDtlsFingerprintFromSdp,
  computeAuthProof,
  verifyAuthProof,
  decodeFrame,
  encodeChunkedFrames,
  encodeJsonFrames,
  decodeJsonPayload,
  ChunkReassembler,
  encodeWsChunks,
  encodeWsCloseChunk,
  decodeWsClosePayload,
  createWsFrameReassembler,
  sendWithBackpressure,
  sendFramesWithBackpressure,
  validateWsProtocols,
  validateSharePath,
  toUint8Array,
} from "../../p2p_protocol.js";
import {
  EtagCache,
  rejectWsClientPort,
  prepareConditionalRequestHeaders,
  finalizeCachedHttpResponse,
} from "./etag_cache.js";
import {
  PREVIEW_RELOAD_MIN_INTERVAL_MS,
  dispatchPreviewReload,
  createPreviewReloadThrottler,
} from "./sw_bridge.js";

export { PREVIEW_RELOAD_MIN_INTERVAL_MS };
export const HTTP_TIMEOUT_MS = 30000;
export const STATS_POLL_MS = 2000;

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function normalizeInBandByeReason(rawReason) {
  if (rawReason === "host-stopped" || rawReason === "kicked" || rawReason === "reroute") {
    return rawReason;
  }
  return "kicked";
}

export function createViewerChannelIO({
  session,
  isClusterMode,
  effectiveRoomId,
  secret,
  setState,
  emitStats,
  maybeMarkLive,
  clearLivenessProbe,
  triggerClusterFailover,
  teardown,
  onPreviewReload = null,
  isFailoverActive = null,
  minReloadIntervalMs = PREVIEW_RELOAD_MIN_INTERVAL_MS,
  now = () => Date.now(),
}) {
  let pendingAuth = null;
  let byeHandled = false;
  let nextStreamId = 1;
  let nextWsId = 1;
  let statsTimer = null;

  const ctrlReassemblers = new Map();
  const pendingHttp = new Map(); // streamId -> { resolve, reject, timer, headReasm, bodyReasm, head, cacheHit, path, method }
  const activeWsCleanups = new Set();
  const etagCache = new EtagCache();

  const reloadThrottler = createPreviewReloadThrottler({
    minIntervalMs: minReloadIntervalMs,
    now,
    isBlocked: () => {
      if (session.closed || byeHandled || !session.authenticated || session.state === "reconnecting") return true;
      try { return typeof isFailoverActive === "function" && Boolean(isFailoverActive()); } catch { return false; }
    },
    onReload: (payload) => {
      if (typeof onPreviewReload === "function") { onPreviewReload(payload); return true; }
      return dispatchPreviewReload(effectiveRoomId, payload);
    },
  });

  function failAllPending(reason) {
    reloadThrottler.clear();
    for (const [streamId, entry] of Array.from(pendingHttp.entries())) {
      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);
      entry.reject(new Error(reason));
    }
    for (const closeFn of Array.from(activeWsCleanups)) {
      try { closeFn(1006, reason); } catch {}
    }
    activeWsCleanups.clear();
  }

  function stopStatsPolling() {
    if (statsTimer) {
      clearInterval(statsTimer);
      statsTimer = null;
    }
  }

  function resetAttemptState() {
    stopStatsPolling();
    reloadThrottler.clear();
    byeHandled = false;
    pendingAuth = null;
    ctrlReassemblers.clear();
  }

  async function pollStatsOnce() {
    if (session.closed || !session.pc || session.state !== "live") return;
    let nextMode = session.mode;
    let nextRtt = session.rttMs;
    try {
      if (typeof session.pc.getStats === "function") {
        const report = await session.pc.getStats();
        let activePair = null;
        let selectedPairId = null;
        const candidates = new Map();

        report.forEach((stat) => {
          if (stat.type === "transport" && stat.selectedCandidatePairId) {
            selectedPairId = stat.selectedCandidatePairId;
          } else if (stat.type === "local-candidate" || stat.type === "remote-candidate") {
            candidates.set(stat.id, stat);
          }
        });

        report.forEach((stat) => {
          if (stat.type !== "candidate-pair") return;
          if (selectedPairId && stat.id === selectedPairId) activePair = stat;
          else if (!activePair && stat.state === "succeeded" && stat.nominated) activePair = stat;
          else if (!activePair && stat.state === "succeeded") activePair = stat;
        });

        if (activePair) {
          if (typeof activePair.currentRoundTripTime === "number" && Number.isFinite(activePair.currentRoundTripTime)) {
            nextRtt = Math.max(0, Math.round(activePair.currentRoundTripTime * 1000));
          }
          const local = candidates.get(activePair.localCandidateId);
          const remote = candidates.get(activePair.remoteCandidateId);
          if (local || remote) {
            const lt = local?.candidateType;
            const rt = remote?.candidateType;
            if (lt === "relay" || rt === "relay") nextMode = "Relay";
            else if (lt === "host" && rt === "host") nextMode = "LAN";
            else nextMode = "P2P Direct";
          }
        }
      }
    } catch {}

    // Fallback RTT probe via ctrl PING/PONG if getStats() lacked currentRoundTripTime
    if (nextRtt === null && session.ctrlDc && session.ctrlDc.readyState === "open" && session.authenticated) {
      const pingFrames = encodeJsonFrames(MSG.PING, 0, { ts: Date.now() });
      sendFramesWithBackpressure(session.ctrlDc, pingFrames).catch(() => {});
    }

    emitStats(nextMode || "P2P Direct", nextRtt);
  }

  function startStatsPolling() {
    stopStatsPolling();
    void pollStatsOnce();
    statsTimer = setInterval(() => { void pollStatsOnce(); }, STATS_POLL_MS);
    statsTimer.unref?.();
  }

  function handleInBandBye(rawReason) {
    if (session.closed || byeHandled) return;
    byeHandled = true;
    const byeReason = normalizeInBandByeReason(rawReason);
    if (byeReason === "host-stopped") {
      teardown("offline", "The host stopped sharing this preview.", { reason: "host-stopped" });
      return;
    }
    if (byeReason === "reroute" && isClusterMode) {
      triggerClusterFailover({
        failedNodeId: session.activeTargetNodeId,
        reason: "reroute",
        remainingWebNodes: 1,
      });
      return;
    }
    teardown("offline", "The host removed this viewer session.", { reason: "kicked" });
  }

  async function handleCtrlFrame(raw) {
    if (session.closed) return;
    const frame = decodeFrame(raw);
    if (frame.streamId !== 0) {
      throw new Error("Control frame must use streamId=0");
    }

    if (!session.authenticated) {
      if (
        frame.type !== MSG.AUTH_CHALLENGE &&
        frame.type !== MSG.AUTH_OK &&
        frame.type !== MSG.AUTH_FAIL
      ) {
        throw new Error(`Unexpected pre-auth ctrl frame type (${frame.type})`);
      }
    } else if (frame.type !== MSG.PONG && frame.type !== MSG.BYE && frame.type !== MSG.PREVIEW_RELOAD) {
      throw new Error(`Unexpected post-auth ctrl frame type (${frame.type})`);
    }

    let reasm = ctrlReassemblers.get(frame.type);
    if (!reasm) {
      reasm = new ChunkReassembler(16 * 1024);
      ctrlReassemblers.set(frame.type, reasm);
    }
    const full = reasm.push(frame.payload, frame.fin);
    if (!full) return;
    ctrlReassemblers.delete(frame.type);

    const payload = decodeJsonPayload(full);

    if (frame.type === MSG.AUTH_CHALLENGE) {
      if (session.authenticated || pendingAuth) {
        teardown("error", "Host sent duplicate authentication challenge", { authFailed: true });
        return;
      }
      if (payload?.type !== undefined && payload.type !== "auth-challenge") {
        teardown("error", "Host sent invalid authentication challenge", { authFailed: true });
        return;
      }
      const hostNonce = typeof payload?.hostNonce === "string" ? payload.hostNonce : "";
      if (!NONCE_HEX_RE.test(hostNonce)) {
        teardown("error", "Host sent invalid authentication challenge", { authFailed: true });
        return;
      }
      const viewerDtlsFp = extractDtlsFingerprintFromSdp(session.pc?.localDescription?.sdp);
      const hostDtlsFp = extractDtlsFingerprintFromSdp(session.pc?.remoteDescription?.sdp);
      if (!viewerDtlsFp || !hostDtlsFp) {
        teardown("error", "Authentication failed (missing WebRTC DTLS fingerprint)", { authFailed: true });
        return;
      }

      setState("authenticating", null);
      const viewerNonce = randomHex(32);
      pendingAuth = { hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp };
      const viewerProof = await computeAuthProof(secret, {
        roomId: effectiveRoomId,
        hostNonce,
        viewerNonce,
        hostDtlsFp,
        viewerDtlsFp,
        role: "viewer",
      });
      if (session.closed) return;
      const respFrames = encodeJsonFrames(MSG.AUTH_RESPONSE, 0, {
        type: "auth-response",
        viewerNonce,
        proof: viewerProof,
        caps: ["preview-reload"],
      });
      await sendFramesWithBackpressure(session.ctrlDc, respFrames);
      return;
    }

    if (frame.type === MSG.AUTH_OK) {
      const authCtx = pendingAuth;
      pendingAuth = null;
      const hijackErr =
        "Authentication failed, remote host does not match share link (possible room hijack or MITM)";
      if (!authCtx || session.authenticated || (payload?.type !== undefined && payload.type !== "auth-ok")) {
        teardown("error", hijackErr, { authFailed: true });
        return;
      }
      const hostProof = typeof payload?.hostProof === "string" ? payload.hostProof : "";
      const currentViewerFp = extractDtlsFingerprintFromSdp(session.pc?.localDescription?.sdp);
      const currentHostFp = extractDtlsFingerprintFromSdp(session.pc?.remoteDescription?.sdp);
      const fpStable =
        Boolean(currentViewerFp && currentHostFp) &&
        currentViewerFp === authCtx.viewerDtlsFp &&
        currentHostFp === authCtx.hostDtlsFp;

      // Mutual authentication + DTLS channel binding: verify host matches BOTH secret AND exact DTLS endpoints
      const hostValid =
        fpStable &&
        (await verifyAuthProof(
          secret,
          {
            roomId: effectiveRoomId,
            hostNonce: authCtx.hostNonce,
            viewerNonce: authCtx.viewerNonce,
            hostDtlsFp: authCtx.hostDtlsFp,
            viewerDtlsFp: authCtx.viewerDtlsFp,
            role: "host",
          },
          hostProof
        ));
      if (session.closed) return;
      if (!hostValid) {
        teardown("error", hijackErr, { authFailed: true });
        return;
      }
      session.authenticated = true;
      maybeMarkLive();
      return;
    }

    if (frame.type === MSG.AUTH_FAIL) {
      teardown("error", payload?.reason || "Authentication rejected by host", { authFailed: true });
      return;
    }

    if (frame.type === MSG.PONG) {
      clearLivenessProbe();
      if (typeof payload?.ts === "number") {
        emitStats(session.mode || "P2P Direct", Math.max(0, Date.now() - payload.ts));
      }
      return;
    }

    if (frame.type === MSG.BYE) {
      handleInBandBye(payload?.reason);
      return;
    }

    if (frame.type === MSG.PREVIEW_RELOAD) {
      reloadThrottler.push(payload);
    }
  }

  async function handleHttpFrame(raw) {
    if (session.closed || !session.authenticated) return;
    const frame = decodeFrame(raw);
    const { type, fin, streamId, payload } = frame;
    const entry = pendingHttp.get(streamId);
    if (!entry) return;

    if (type === MSG.HTTP_ERR) {
      if (!entry.errReasm) entry.errReasm = new ChunkReassembler(16 * 1024);
      const full = entry.errReasm.push(payload, fin);
      if (!full) return;
      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);
      let errObj = null;
      try { errObj = decodeJsonPayload(full); } catch {}
      const status = Number(errObj?.status) || 502;
      const message = String(errObj?.message || "Host request error");
      // Return HTTP-level 4xx (like 403 Forbidden / 429) cleanly as an HTTP Response
      if (status >= 400 && status < 500) {
        entry.resolve({
          status,
          statusText: status === 403 ? "Forbidden" : "Error",
          headers: [["Content-Type", "text/plain; charset=utf-8"]],
          body: utf8Enc.encode(message),
        });
      } else {
        entry.reject(new Error(`HTTP ${status} (${message})`));
      }
      return;
    }

    if (type === MSG.HTTP_RES_HEAD) {
      if (!entry.headReasm) entry.headReasm = new ChunkReassembler(MAX_HTTP_HEAD_BYTES);
      const full = entry.headReasm.push(payload, fin);
      if (!full) return;
      entry.headReasm = null;
      entry.head = decodeJsonPayload(full);
      entry.bodyReasm = new ChunkReassembler(MAX_HTTP_RES_BODY_BYTES);
      return;
    }

    if (type === MSG.HTTP_RES_BODY) {
      if (!entry.head || !entry.bodyReasm) {
        clearTimeout(entry.timer);
        pendingHttp.delete(streamId);
        entry.reject(new Error("Received HTTP_RES_BODY before HTTP_RES_HEAD"));
        return;
      }
      let fullBody;
      try {
        fullBody = entry.bodyReasm.push(payload, fin);
      } catch (err) {
        clearTimeout(entry.timer);
        pendingHttp.delete(streamId);
        entry.reject(err);
        return;
      }
      if (!fullBody) return;

      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);
      try {
        entry.resolve(await finalizeCachedHttpResponse(entry, fullBody, etagCache));
      } catch (err) {
        entry.reject(err);
      }
    }
  }

  async function httpRequest({ method = "GET", path = "/", headers = [], body = null }) {
    if (session.closed || !session.authenticated || !session.httpDc || session.httpDc.readyState !== "open") {
      throw new Error("Live Share P2P tunnel is not connected");
    }

    const pathCheck = validateSharePath(path);
    if (!pathCheck.ok) {
      return {
        status: 403,
        statusText: "Forbidden",
        headers: [["Content-Type", "text/plain; charset=utf-8"]],
        body: utf8Enc.encode(`Forbidden (${pathCheck.reason})`),
      };
    }

    const upperMethod = String(method || "GET").toUpperCase();
    const { outHeaders, cacheHit } = prepareConditionalRequestHeaders(
      etagCache,
      upperMethod,
      pathCheck.path,
      headers
    );
    const bodyBytes = body && body.byteLength ? toUint8Array(body) : null;
    const hasBody = Boolean(bodyBytes && bodyBytes.byteLength > 0);
    const streamId = nextStreamId++;
    if (nextStreamId > 0x7fffffff) nextStreamId = 1;

    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pendingHttp.delete(streamId)) {
          if (session.httpDc && session.httpDc.readyState === "open") {
            const abortFrames = encodeJsonFrames(MSG.HTTP_ABORT, streamId, { reason: "timeout" });
            sendFramesWithBackpressure(session.httpDc, abortFrames).catch(() => {});
          }
          reject(new Error("Timed out waiting for host response"));
        }
      }, HTTP_TIMEOUT_MS);

      pendingHttp.set(streamId, {
        resolve,
        reject,
        timer,
        headReasm: null,
        bodyReasm: null,
        errReasm: null,
        head: null,
        cacheHit,
        path: pathCheck.path,
        method: upperMethod,
      });

      const dc = session.httpDc;
      (async () => {
        try {
          const headFrames = encodeJsonFrames(MSG.HTTP_REQ_HEAD, streamId, {
            method: upperMethod,
            path: pathCheck.path,
            headers: outHeaders,
            hasBody,
          });
          await sendFramesWithBackpressure(dc, headFrames);
          if (hasBody) {
            const bodyFrames = encodeChunkedFrames(MSG.HTTP_REQ_BODY, streamId, bodyBytes);
            await sendFramesWithBackpressure(dc, bodyFrames);
          }
        } catch (err) {
          if (pendingHttp.delete(streamId)) {
            clearTimeout(timer);
            reject(err);
          }
        }
      })();
    });
  }

  function openWebSocket({ path, protocols = [], clientPort }) {
    if (!clientPort) return;
    if (session.closed || !session.authenticated || !session.pc) {
      rejectWsClientPort(clientPort, "Live Share P2P tunnel is not connected", 1006);
      return;
    }

    const pathCheck = validateSharePath(path);
    if (!pathCheck.ok) {
      rejectWsClientPort(clientPort, `Forbidden (${pathCheck.reason})`, 1008);
      return;
    }

    const validProtos = validateWsProtocols(protocols);
    if (validProtos === null) {
      rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
      return;
    }

    const wsId = nextWsId++;
    const dc = session.pc.createDataChannel(`ws:${wsId}`, { ordered: true });
    dc.binaryType = "arraybuffer";

    let wsClosed = false;
    let wsOpened = false;
    let sendChain = Promise.resolve();
    const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_WS_MSG_BYTES });

    const cleanup = (code = 1006, reason = "", wasClean = false) => {
      if (wsClosed) return;
      wsClosed = true;
      activeWsCleanups.delete(cleanup);
      reassembler.reset();
      try {
        clientPort.postMessage({ type: "close", code, reason, wasClean });
        clientPort.close();
      } catch {}
      try { dc.close(); } catch {}
    };

    activeWsCleanups.add(cleanup);

    const sendOpenHandshake = () => {
      if (wsClosed) return;
      try {
        dc.send(JSON.stringify({ type: "ws-open", path: pathCheck.path, protocols: validProtos }));
      } catch {
        cleanup(1006, "Failed to send ws-open", false);
      }
    };
    if (dc.readyState === "open") sendOpenHandshake();
    else dc.onopen = sendOpenHandshake;

    dc.onmessage = (ev) => {
      if (wsClosed) return;

      if (!wsOpened) {
        if (typeof ev.data !== "string") {
          cleanup(1002, "Unexpected binary frame before ws-opened", false);
          return;
        }
        let msg;
        try { msg = JSON.parse(ev.data); } catch {
          cleanup(1002, "Invalid ws-opened JSON", false);
          return;
        }
        if (msg?.type === "ws-opened") {
          wsOpened = true;
          clientPort.onmessage = (portEv) => {
            const m = portEv.data;
            if (!m || wsClosed) return;
            if (m.type === "send") {
              const opcode = m.binary ? WS_OP.BINARY : WS_OP.TEXT;
              const payloadBytes = m.binary ? toUint8Array(m.data) : utf8Enc.encode(String(m.data));
              const chunks = encodeWsChunks(opcode, payloadBytes);
              sendChain = sendChain
                .then(() => { if (!wsClosed) return sendFramesWithBackpressure(dc, chunks); })
                .catch(() => cleanup(1006, "WebSocket send error", false));
            } else if (m.type === "close") {
              const code = m.code ?? 1000;
              const reason = m.reason || "";
              const closeChunk = encodeWsCloseChunk(code, reason);
              sendChain = sendChain
                .then(() => {
                  if (!wsClosed && dc.readyState === "open") return sendWithBackpressure(dc, closeChunk);
                })
                .catch(() => {})
                .finally(() => cleanup(code, reason, true));
            }
          };
          clientPort.start?.();
          clientPort.postMessage({ type: "open", protocol: msg.protocol || "" });
          return;
        }
        if (msg?.type === "ws-close") {
          cleanup(Number(msg.code) || 1006, String(msg.reason || ""), false);
          return;
        }
        cleanup(1002, "Unexpected WebSocket handshake message", false);
        return;
      }

      if (typeof ev.data === "string") {
        cleanup(1002, "Unexpected text frame on WebSocket DataChannel", false);
        return;
      }

      let assembled;
      try {
        assembled = reassembler.push(ev.data);
      } catch (err) {
        cleanup(typeof err?.wsCode === "number" ? err.wsCode : 1002, String(err?.message || err), false);
        return;
      }
      if (!assembled) return;

      if (assembled.opcode === WS_OP.TEXT) {
        clientPort.postMessage({ type: "message", binary: false, data: utf8Dec.decode(assembled.payload) });
      } else if (assembled.opcode === WS_OP.BINARY) {
        const buf =
          assembled.payload.byteOffset === 0 &&
          assembled.payload.byteLength === assembled.payload.buffer.byteLength
            ? assembled.payload.buffer
            : assembled.payload.buffer.slice(
                assembled.payload.byteOffset,
                assembled.payload.byteOffset + assembled.payload.byteLength
              );
        clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
      } else if (assembled.opcode === WS_OP.CLOSE) {
        const { code, reason } = decodeWsClosePayload(assembled.payload);
        cleanup(code, reason, true);
      }
    };

    dc.onclose = () => cleanup(1006, "WebSocket channel closed", false);
    dc.onerror = () => cleanup(1006, "WebSocket channel error", false);
  }

  return {
    handleCtrlFrame,
    handleHttpFrame,
    httpRequest,
    openWebSocket,
    startStatsPolling,
    stopStatsPolling,
    failAllPending,
    resetAttemptState,
    clearEtagCache: () => etagCache.clear(),
  };
}
