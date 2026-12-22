// Guest Port-4000 HTTP/1.1 VM Proxy & HTTP DataChannel Stream Handler (Per-Peer Isolated)

import {
  SHARE_TARGET_PORT,
  MSG,
  MAX_HTTP_PER_PEER,
  MAX_HTTP_HEAD_BYTES,
  MAX_HTTP_REQ_BODY_BYTES,
  MAX_HTTP_RES_BODY_BYTES,
  HTTP_TOKEN_RE,
  decodeFrame,
  encodeChunkedFrames,
  encodeJsonFrames,
  decodeJsonPayload,
  ChunkReassembler,
  sendFramesWithBackpressure,
  shouldGzipResponse,
  gzipBytes,
  isValidHttpHeaderValue,
  validateSharePath,
  concatUint8Arrays,
  toUint8Array,
} from "../../p2p_protocol.js";
import { CRLF, CRLF2, latin1Enc, latin1Dec, StreamBuffer } from "../shared/http1_wire.js";

export const HTTP_STREAM_TIMEOUT_MS = 20000;
export const GUEST_HTTP_TIMEOUT_MS = 30000;

const STRIP_REQ_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "expect",
  "content-length",
  "cookie",
  "origin",
  "referer",
  "accept-encoding",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
]);

const STRIP_RES_HEADERS = new Set([
  "set-cookie",
  "connection",
  "keep-alive",
  "transfer-encoding",
  "content-length",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "upgrade",
]);

export function clearStreamUploadTimer(st) {
  if (st && st.uploadTimer) {
    clearTimeout(st.uploadTimer);
    st.uploadTimer = null;
  }
}

export async function executeGuestHttp4000(
  vm,
  req,
  cookieJar,
  activeCleanups,
  abortSignal,
  timeoutMs = GUEST_HTTP_TIMEOUT_MS
) {
  const method = String(req.method || "GET").toUpperCase();
  if (!HTTP_TOKEN_RE.test(method)) {
    const err = new Error("Invalid HTTP method");
    err.httpStatus = 400;
    throw err;
  }

  const pathCheck = validateSharePath(req.path);
  if (!pathCheck.ok) {
    const err = new Error(`Forbidden: ${pathCheck.reason}`);
    err.httpStatus = 403;
    throw err;
  }

  const bodyBytes = req.body && req.body.byteLength ? toUint8Array(req.body) : null;
  if (bodyBytes && bodyBytes.byteLength > MAX_HTTP_REQ_BODY_BYTES) {
    const err = new Error(`Request body exceeds ${MAX_HTTP_REQ_BODY_BYTES} bytes`);
    err.httpStatus = 413;
    throw err;
  }

  const hostHeader = `127.0.0.1:${SHARE_TARGET_PORT}`;
  // Rewrite Host to guest loopback and omit viewer's Origin so Phoenix check_origin passes cleanly.
  let head = `${method} ${pathCheck.path} HTTP/1.1\r\nHost: ${hostHeader}\r\n`;

  const rawHeaders = Array.isArray(req.headers) ? req.headers : [];
  if (rawHeaders.length > 128) {
    const err = new Error("Too many HTTP request headers");
    err.httpStatus = 431;
    throw err;
  }

  for (const entry of rawHeaders) {
    if (!Array.isArray(entry) || entry.length < 2) continue;
    const k = entry[0];
    const v = String(entry[1]);
    if (typeof k !== "string" || !HTTP_TOKEN_RE.test(k)) {
      const err = new Error("Invalid HTTP request header name");
      err.httpStatus = 400;
      throw err;
    }
    if (!isValidHttpHeaderValue(v)) {
      const err = new Error(`Invalid HTTP request header value for ${k}`);
      err.httpStatus = 400;
      throw err;
    }
    const lk = k.toLowerCase();
    if (STRIP_REQ_HEADERS.has(lk)) continue;
    head += `${k}: ${v}\r\n`;
  }

  head += "Accept-Encoding: identity\r\n";

  const cookieStr = cookieJar ? cookieJar.headerValue() : "";
  if (cookieStr && isValidHttpHeaderValue(cookieStr)) {
    head += `Cookie: ${cookieStr}\r\n`;
  }

  if (bodyBytes && bodyBytes.byteLength > 0) {
    head += `Content-Length: ${bodyBytes.byteLength}\r\n`;
  } else if (method === "POST" || method === "PUT" || method === "PATCH") {
    head += "Content-Length: 0\r\n";
  }
  head += "Connection: close\r\n\r\n";

  const headBytes = latin1Enc(head);

  if (abortSignal?.aborted) throw new Error("Request aborted");

  let timedOut = false;
  let sock = null;
  let sockClosed = false;
  let writer = null;
  let reader = null;
  let cleaned = false;
  let timeoutTimer = null;
  let rejectCancel = null;

  const closeRawSock = (s) => {
    if (!s || sockClosed) return;
    sockClosed = true;
    try { s.close(); } catch {}
  };

  const makeTimeoutError = () => {
    const err = new Error(`Guest HTTP request timed out after ${timeoutMs}ms`);
    err.httpStatus = 504;
    return err;
  };

  const closeSock = () => {
    if (cleaned) {
      closeRawSock(sock);
      return;
    }
    cleaned = true;
    if (timeoutTimer) {
      clearTimeout(timeoutTimer);
      timeoutTimer = null;
    }
    activeCleanups.delete(closeSock);
    abortSignal?.removeEventListener?.("abort", onAbort);
    try { writer?.releaseLock(); } catch {}
    try { reader?.cancel().catch(() => {}); } catch {}
    try { reader?.releaseLock(); } catch {}
    closeRawSock(sock);
  };

  const onAbort = () => {
    closeSock();
    rejectCancel?.(new Error("Request aborted"));
  };

  const cancelPromise = new Promise((_, reject) => {
    rejectCancel = reject;
  });
  cancelPromise.catch(() => {});

  activeCleanups.add(closeSock);
  abortSignal?.addEventListener?.("abort", onAbort, { once: true });

  if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timeoutTimer = setTimeout(() => {
      timeoutTimer = null;
      timedOut = true;
      closeSock();
      rejectCancel?.(makeTimeoutError());
    }, timeoutMs);
  }

  try {
    // Hardcoded port 4000 ONLY
    const connectPromise = Promise.resolve().then(() => vm.connect(SHARE_TARGET_PORT));
    connectPromise.then(
      (lateSock) => {
        if (cleaned || timedOut || abortSignal?.aborted) {
          closeRawSock(lateSock);
        }
      },
      () => {}
    );

    sock = await Promise.race([connectPromise, cancelPromise]);
    if (abortSignal?.aborted) {
      closeRawSock(sock);
      throw new Error("Request aborted");
    }
    if (timedOut) {
      closeRawSock(sock);
      throw makeTimeoutError();
    }

    writer = sock.writable.getWriter();
    reader = sock.readable.getReader();
    const sb = new StreamBuffer(reader);

    const ioPromise = (async () => {
      if (bodyBytes && bodyBytes.byteLength > 0) {
        await writer.write(concatUint8Arrays([headBytes, bodyBytes], headBytes.byteLength + bodyBytes.byteLength));
      } else {
        await writer.write(headBytes);
      }
      await writer.close().catch(() => {});

      const rawHead = await sb.readUntil(CRLF2, MAX_HTTP_HEAD_BYTES);
      if (!rawHead) throw new Error("Guest closed connection before HTTP response headers");

      const lines = latin1Dec(rawHead).split("\r\n");
      const statusLine = lines[0] || "";
      const m = /^HTTP\/\d+\.\d+\s+(\d{3})(?:\s+(.*))?$/.exec(statusLine);
      if (!m) throw new Error(`Malformed HTTP status line: ${statusLine}`);
      const status = Number(m[1]);
      const statusText = m[2] || "";

      const headers = [];
      let contentLength = null;
      let isChunked = false;
      let contentType = "";
      let contentEncoding = "";

      for (let i = 1; i < lines.length; i++) {
        const idx = lines[i].indexOf(":");
        if (idx <= 0) continue;
        const name = lines[i].slice(0, idx).trim();
        const val = lines[i].slice(idx + 1).trim();
        const lk = name.toLowerCase();
        if (lk === "set-cookie" && cookieJar) {
          cookieJar.ingestSetCookie(val);
          continue;
        }
        if (lk === "content-length") {
          if (!/^\d+$/.test(val)) throw new Error(`Malformed Content-Length: ${val}`);
          const parsedCl = Number(val);
          if (!Number.isSafeInteger(parsedCl) || parsedCl < 0) {
            throw new Error(`Invalid Content-Length: ${val}`);
          }
          if (contentLength !== null && contentLength !== parsedCl) {
            throw new Error("Conflicting Content-Length headers");
          }
          contentLength = parsedCl;
        }
        if (lk === "transfer-encoding" && val.toLowerCase().includes("chunked")) {
          isChunked = true;
        }
        if (lk === "content-type") contentType = val;
        if (lk === "content-encoding") contentEncoding = val;
        if (STRIP_RES_HEADERS.has(lk)) continue;
        headers.push([name, val]);
      }

      let body = new Uint8Array(0);
      if (
        method !== "HEAD" &&
        status !== 204 &&
        status !== 205 &&
        status !== 304 &&
        !(status >= 100 && status < 200)
      ) {
        if (isChunked) {
          const chunks = [];
          let total = 0;
          while (true) {
            const lineBytes = await sb.readUntil(CRLF, 4096);
            if (!lineBytes) throw new Error("Unexpected EOF in chunked response");
            const sizeHex = latin1Dec(lineBytes).split(";")[0].trim();
            if (!/^[0-9a-fA-F]+$/.test(sizeHex)) {
              throw new Error(`Malformed HTTP chunk size: ${sizeHex}`);
            }
            const size = parseInt(sizeHex, 16);
            if (!Number.isSafeInteger(size) || size < 0) {
              throw new Error(`Invalid HTTP chunk size: ${sizeHex}`);
            }
            if (size === 0) {
              while (true) {
                const trailer = await sb.readUntil(CRLF, 4096).catch(() => null);
                if (!trailer || trailer.length === 0) break;
              }
              break;
            }
            if (size > MAX_HTTP_RES_BODY_BYTES || total + size > MAX_HTTP_RES_BODY_BYTES) {
              throw new Error(`Guest HTTP response exceeds maximum size (${MAX_HTTP_RES_BODY_BYTES} bytes)`);
            }
            chunks.push(await sb.readExact(size));
            const term = await sb.readExact(2);
            if (term[0] !== 13 || term[1] !== 10) {
              throw new Error("Malformed HTTP chunk terminator");
            }
            total += size;
          }
          body = concatUint8Arrays(chunks, total);
        } else if (contentLength !== null) {
          if (contentLength > MAX_HTTP_RES_BODY_BYTES) {
            throw new Error(`Guest HTTP response exceeds maximum size (${MAX_HTTP_RES_BODY_BYTES} bytes)`);
          }
          body = contentLength > 0 ? await sb.readExact(contentLength) : new Uint8Array(0);
        } else {
          body = await sb.readRest(MAX_HTTP_RES_BODY_BYTES);
        }
      }

      return { status, statusText, headers, body, contentType, contentEncoding };
    })();
    ioPromise.catch(() => {});

    return await Promise.race([ioPromise, cancelPromise]);
  } finally {
    closeSock();
  }
}

export async function sendHttpError(peer, streamId, status, message) {
  if (peer.closed || !peer.httpDc || peer.httpDc.readyState !== "open") return;
  try {
    const frames = encodeJsonFrames(MSG.HTTP_ERR, streamId, { status, message });
    await sendFramesWithBackpressure(peer.httpDc, frames);
  } catch {}
}

export function createPeerHttpHandler({
  resolveVm,
  httpStreamTimeoutMs = HTTP_STREAM_TIMEOUT_MS,
  guestHttpTimeoutMs = GUEST_HTTP_TIMEOUT_MS,
}) {
  async function dispatchHttpRequest(peer, streamId, st, bodyBytes) {
    if (peer.closed || st.aborted) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      return;
    }

    const head = st.head;
    const pathCheck = validateSharePath(head.path);
    if (!pathCheck.ok) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 403, `Forbidden: ${pathCheck.reason}`);
      return;
    }

    if (peer.activeHttpCount >= MAX_HTTP_PER_PEER) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 429, "Too many concurrent HTTP requests");
      return;
    }

    const activeVm = resolveVm();
    if (!activeVm) {
      if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
      await sendHttpError(peer, streamId, 503, "Host Phoenix VM is not running");
      return;
    }

    peer.activeHttpCount++;
    try {
      const method = String(head.method || "GET").toUpperCase();
      const idempotent = method === "GET" || method === "HEAD";
      const maxAttempts = idempotent ? 2 : 1;
      let res = null;
      let lastErr = null;

      for (let attempt = 0; attempt < maxAttempts; attempt++) {
        try {
          res = await executeGuestHttp4000(
            activeVm,
            {
              method,
              path: pathCheck.path,
              headers: head.headers,
              body: bodyBytes,
            },
            peer.cookieJar,
            peer.activeGuestCleanups,
            st.abortController?.signal || null,
            guestHttpTimeoutMs
          );
          break;
        } catch (err) {
          lastErr = err;
          if (err?.httpStatus || peer.closed || st.aborted || attempt + 1 >= maxAttempts) {
            throw err;
          }
          const msg = String(err?.message || err);
          const retryable =
            msg.includes("ECONNREFUSED") ||
            msg.includes("Connection refused") ||
            msg.includes("before HTTP response headers") ||
            msg.includes("Unexpected EOF");
          if (!retryable) throw err;
          await new Promise((r) => setTimeout(r, 150));
        }
      }

      if (!res) throw lastErr || new Error("Guest request failed");
      if (peer.closed || st.aborted) return;

      let outBody = res.body;
      let compressed = null;
      if (shouldGzipResponse(res.contentType, outBody.byteLength, res.contentEncoding)) {
        const gz = await gzipBytes(outBody);
        if (gz && gz.byteLength < outBody.byteLength) {
          outBody = gz;
          compressed = "gzip";
        }
      }

      if (peer.closed || st.aborted) return;

      const headFrames = encodeJsonFrames(MSG.HTTP_RES_HEAD, streamId, {
        status: res.status,
        statusText: res.statusText,
        headers: res.headers,
        compressed,
      });
      await sendFramesWithBackpressure(peer.httpDc, headFrames, st.abortController?.signal || null);

      const bodyFrames = encodeChunkedFrames(MSG.HTTP_RES_BODY, streamId, outBody);
      await sendFramesWithBackpressure(peer.httpDc, bodyFrames, st.abortController?.signal || null);
    } catch (err) {
      if (!peer.closed && !st.aborted) {
        const status = typeof err?.httpStatus === "number" ? err.httpStatus : 502;
        await sendHttpError(peer, streamId, status, String(err?.message || err));
      }
    } finally {
      peer.activeHttpCount--;
      if (peer.httpStreams.get(streamId) === st) {
        peer.httpStreams.delete(streamId);
      }
    }
  }

  async function handleHttpFrame(peer, raw) {
    const frame = decodeFrame(raw);
    const { type, fin, streamId, payload } = frame;
    if (streamId < 1) {
      throw new Error("HTTP streamId must be >= 1");
    }

    if (type === MSG.HTTP_ABORT) {
      const existing = peer.httpStreams.get(streamId);
      if (existing) {
        existing.aborted = true;
        clearStreamUploadTimer(existing);
        try { existing.abortController?.abort(); } catch {}
        peer.httpStreams.delete(streamId);
      }
      return;
    }

    if (type === MSG.HTTP_REQ_HEAD) {
      let st = peer.httpStreams.get(streamId);
      if (!st) {
        if (peer.httpStreams.size >= MAX_HTTP_PER_PEER * 2) {
          await sendHttpError(peer, streamId, 429, "Too many concurrent requests");
          return;
        }
        st = {
          stage: "head",
          headReassembler: new ChunkReassembler(MAX_HTTP_HEAD_BYTES),
          bodyReassembler: null,
          head: null,
          aborted: false,
          abortController: typeof AbortController === "function" ? new AbortController() : null,
          uploadTimer: null,
        };
        if (Number.isFinite(httpStreamTimeoutMs) && httpStreamTimeoutMs > 0) {
          st.uploadTimer = setTimeout(() => {
            st.uploadTimer = null;
            if (peer.closed) return;
            if (peer.httpStreams.get(streamId) !== st) return;
            if (st.stage === "head" || st.stage === "body" || st.stage === "draining") {
              const wasDraining = st.stage === "draining";
              st.aborted = true;
              st.headReassembler = null;
              st.bodyReassembler = null;
              peer.httpStreams.delete(streamId);
              if (!wasDraining) {
                void sendHttpError(peer, streamId, 408, "HTTP request upload timed out");
              }
            }
          }, httpStreamTimeoutMs);
          st.uploadTimer.unref?.();
        }
        peer.httpStreams.set(streamId, st);
      }
      if (st.stage !== "head") {
        st.aborted = true;
        try { st.abortController?.abort(); } catch {}
        clearStreamUploadTimer(st);
        await sendHttpError(peer, streamId, 400, "Duplicate HTTP_REQ_HEAD");
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        return;
      }

      let fullHead;
      try {
        fullHead = st.headReassembler.push(payload, fin);
      } catch (err) {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 431, err.message);
        return;
      }
      if (!fullHead) return;

      let parsedHead;
      try {
        parsedHead = decodeJsonPayload(fullHead);
      } catch {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 400, "Invalid HTTP_REQ_HEAD JSON");
        return;
      }
      if (!parsedHead || typeof parsedHead !== "object") {
        clearStreamUploadTimer(st);
        if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        await sendHttpError(peer, streamId, 400, "Malformed HTTP_REQ_HEAD");
        return;
      }

      st.head = parsedHead;
      st.headReassembler = null;

      if (parsedHead.hasBody) {
        st.stage = "body";
        st.bodyReassembler = new ChunkReassembler(MAX_HTTP_REQ_BODY_BYTES);
        return;
      }

      clearStreamUploadTimer(st);
      st.stage = "running";
      void dispatchHttpRequest(peer, streamId, st, new Uint8Array(0));
      return;
    }

    if (type === MSG.HTTP_REQ_BODY) {
      const st = peer.httpStreams.get(streamId);
      if (st && st.stage === "draining") {
        if (fin) {
          clearStreamUploadTimer(st);
          if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        }
        return;
      }
      if (!st || st.stage !== "body" || !st.bodyReassembler) {
        await sendHttpError(peer, streamId, 400, "Unexpected HTTP_REQ_BODY");
        return;
      }
      let fullBody;
      try {
        fullBody = st.bodyReassembler.push(payload, fin);
      } catch (err) {
        st.bodyReassembler = null;
        if (fin) {
          clearStreamUploadTimer(st);
          if (peer.httpStreams.get(streamId) === st) peer.httpStreams.delete(streamId);
        } else {
          st.stage = "draining";
        }
        await sendHttpError(peer, streamId, 413, err.message);
        return;
      }
      if (!fullBody) return;

      clearStreamUploadTimer(st);
      st.bodyReassembler = null;
      st.stage = "running";
      void dispatchHttpRequest(peer, streamId, st, fullBody);
      return;
    }

    throw new Error(`Unexpected HTTP DataChannel message type: ${type}`);
  }

  return {
    handleHttpFrame,
    sendHttpError,
  };
}
