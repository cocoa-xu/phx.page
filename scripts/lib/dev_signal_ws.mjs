import crypto from "node:crypto";
import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  ROOM_ID_RE,
  handleRoomAlarm,
  handleRoomClose,
  handleRoomFetch,
  handleRoomMessage,
} from "../../infra/signal-worker/src/protocol.js";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SIGNAL_MAX_PAYLOAD = 64 * 1024;
const SIGNAL_MAX_FRAG_CHUNKS = 64;
const SIGNAL_MAX_SOCKETS = 256;
const SIGNAL_MAX_WRITE_QUEUE_BYTES = 256 * 1024;
const SIGNAL_HEARTBEAT_MS = 25000;

export function isAllowedSignalOrigin(originHeader, _reqHostHeader, serverHost, serverPort) {
  if (typeof originHeader !== "string" || !originHeader.trim()) return false;
  let originUrl;
  try {
    originUrl = new URL(originHeader.trim());
  } catch {
    return false;
  }
  if (originUrl.protocol !== "http:" && originUrl.protocol !== "https:") return false;
  const origHostname = originUrl.hostname.toLowerCase();
  const effectivePort = originUrl.port
    ? Number(originUrl.port)
    : originUrl.protocol === "https:"
      ? 443
      : 80;
  if (effectivePort !== Number(serverPort)) return false;
  if (
    origHostname === "localhost" ||
    origHostname === "127.0.0.1" ||
    origHostname === "::1" ||
    origHostname === "[::1]"
  ) {
    return true;
  }
  const configuredHost = String(serverHost || "").trim().toLowerCase();
  if (configuredHost && configuredHost !== "0.0.0.0" && configuredHost !== "::") {
    const normalizedServerHost =
      configuredHost.includes(":") && !configuredHost.startsWith("[")
        ? `[${configuredHost}]`
        : configuredHost;
    if (origHostname === normalizedServerHost || origHostname === configuredHost) return true;
  }
  return false;
}

function encodeServerWsFrame(opcode, payloadBuf = Buffer.alloc(0)) {
  const payload = Buffer.isBuffer(payloadBuf) ? payloadBuf : Buffer.from(payloadBuf);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return len > 0 ? Buffer.concat([header, payload]) : header;
}

function isValidWebSocketKey(key) {
  if (typeof key !== "string") return false;
  const trimmed = key.trim();
  if (!/^[A-Za-z0-9+/]{22}==$/.test(trimmed)) return false;
  try {
    return Buffer.from(trimmed, "base64").length === 16;
  } catch {
    return false;
  }
}

function rejectUpgrade(socket, statusCode, statusText, body = statusText) {
  try {
    const bodyBuf = Buffer.from(body, "utf8");
    socket.end(
      `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
        `Content-Type: text/plain; charset=utf-8\r\n` +
        `Content-Length: ${bodyBuf.length}\r\n` +
        `Connection: close\r\n\r\n` +
        body
    );
  } catch {}
  setTimeout(() => {
    try {
      socket.destroy();
    } catch {}
  }, 100).unref();
}

function parseDevSignalDoRoute(url, originHeader) {
  const originStr = String(originHeader || "").trim().toLowerCase();
  const hasRoom = url.searchParams.has("room");
  const hasCluster = url.searchParams.has("cluster");
  const hasEnroll = url.searchParams.has("enroll");
  const modeCount = (hasRoom ? 1 : 0) + (hasCluster ? 1 : 0) + (hasEnroll ? 1 : 0);

  if (
    modeCount !== 1 ||
    url.searchParams.getAll("room").length > 1 ||
    url.searchParams.getAll("cluster").length > 1 ||
    url.searchParams.getAll("enroll").length > 1 ||
    url.searchParams.getAll("role").length > 1
  ) {
    return { ok: false, error: "Missing or conflicting signaling parameters" };
  }

  if (hasCluster) {
    const clusterId = (url.searchParams.get("cluster") || "").trim();
    const role = (url.searchParams.get("role") || "").trim().toLowerCase();
    if (!CLUSTER_ID_RE.test(clusterId) || (role !== "node" && role !== "viewer")) {
      return { ok: false, error: "Invalid cluster signaling parameters" };
    }
    return { ok: true, doName: `cluster:${clusterId}`, url, origin: originStr };
  }

  if (hasEnroll) {
    const enrollId = (url.searchParams.get("enroll") || "").trim();
    const role = (url.searchParams.get("role") || "").trim().toLowerCase();
    const clusterIdParams = url.searchParams.getAll("clusterId");
    const clusterId = clusterIdParams.length === 1 ? clusterIdParams[0].trim() : "";
    if (
      !ENROLL_ID_RE.test(enrollId) ||
      (role !== "controller" && role !== "joiner") ||
      clusterIdParams.length !== 1 ||
      !CLUSTER_ID_RE.test(clusterId)
    ) {
      return { ok: false, error: "Invalid enrollment signaling parameters" };
    }
    return { ok: true, doName: `enroll:${enrollId}`, url, origin: originStr };
  }

  const roomId = (url.searchParams.get("room") || "").trim();
  const rawRole = url.searchParams.get("role");
  const roleHint = rawRole === null || rawRole === "" ? null : rawRole.trim().toLowerCase();
  if (!ROOM_ID_RE.test(roomId) || (roleHint !== null && roleHint !== "host" && roleHint !== "viewer")) {
    return { ok: false, error: "Invalid room signaling parameters" };
  }
  return { ok: true, doName: `room:${roomId}`, url, origin: originStr };
}

export function attachDevSignalServer(httpServer, { host = "127.0.0.1", port = 8080 } = {}) {
  const localDoContexts = new Map();
  const sockets = new Set();

  function getOrCreateLocalDoCtx(doName) {
    let ctx = localDoContexts.get(doName);
    if (ctx) return ctx;
    const store = new Map();
    let alarmAt = null;
    let alarmTimer = null;
    const socketMap = new Map();

    const clearAlarmTimer = () => {
      if (alarmTimer) {
        clearTimeout(alarmTimer);
        alarmTimer = null;
      }
    };

    ctx = {
      storage: {
        async get(key) {
          return store.has(key) ? structuredClone(store.get(key)) : undefined;
        },
        async put(key, val) {
          store.set(key, structuredClone(val));
        },
        async delete(key) {
          store.delete(key);
        },
        async getAlarm() {
          return alarmAt;
        },
        async setAlarm(ts) {
          alarmAt = ts;
          clearAlarmTimer();
          const delay = Math.max(0, ts - Date.now());
          alarmTimer = setTimeout(() => {
            alarmTimer = null;
            alarmAt = null;
            void handleRoomAlarm(ctx);
          }, delay);
          alarmTimer.unref?.();
        },
        async deleteAlarm() {
          alarmAt = null;
          clearAlarmTimer();
        },
      },
      acceptWebSocket(doWs, tags = []) {
        socketMap.set(doWs, [...tags]);
      },
      getWebSockets(tag) {
        const out = [];
        for (const [s, tags] of socketMap.entries()) {
          if (!tag || tags.includes(tag)) out.push(s);
        }
        return out;
      },
      removeWebSocket(doWs) {
        socketMap.delete(doWs);
      },
      destroy() {
        clearAlarmTimer();
        socketMap.clear();
      },
    };
    localDoContexts.set(doName, ctx);
    return ctx;
  }

  function handleDisconnect(ws) {
    sockets.delete(ws);
    if (!ws.doBridge) return;
    const { ctx, doWs } = ws.doBridge;
    ws.doBridge = null;
    void Promise.resolve(handleRoomClose(ctx, doWs)).finally(() => {
      ctx.removeWebSocket(doWs);
    });
  }

  function createWsConnection(socket, initialHead, doRoute) {
    let closed = false;
    let closeSent = false;
    let buf = Buffer.alloc(0);
    let fragChunks = null;
    let fragTotal = 0;

    const ws = {
      isAlive: true,
      doBridge: null,
      sendRaw(opcode, payloadBuf) {
        if (closed || socket.destroyed || !socket.writable) return false;
        if (socket.writableLength > SIGNAL_MAX_WRITE_QUEUE_BYTES) {
          ws.terminate();
          return false;
        }
        try {
          socket.write(encodeServerWsFrame(opcode, payloadBuf));
          return true;
        } catch {
          return false;
        }
      },
      sendText(str) {
        return ws.sendRaw(0x1, Buffer.from(str, "utf8"));
      },
      close(code = 1000, reason = "") {
        if (closed) return;
        if (!closeSent) {
          closeSent = true;
          const reasonBuf = Buffer.from(String(reason || ""), "utf8").subarray(0, 123);
          const payload = Buffer.allocUnsafe(2 + reasonBuf.length);
          payload.writeUInt16BE(code & 0xffff, 0);
          reasonBuf.copy(payload, 2);
          ws.sendRaw(0x8, payload);
        }
        closed = true;
        handleDisconnect(ws);
        try {
          socket.end();
        } catch {}
        setTimeout(() => {
          try {
            if (!socket.destroyed) socket.destroy();
          } catch {}
        }, 500).unref();
      },
      terminate() {
        if (closed) return;
        closed = true;
        handleDisconnect(ws);
        try {
          socket.destroy();
        } catch {}
      },
    };

    sockets.add(ws);

    const ctx = getOrCreateLocalDoCtx(doRoute.doName);
    let attachment = null;
    const doWs = {
      send(data) {
        ws.sendText(typeof data === "string" ? data : String(data));
      },
      close(code = 1000, reason = "") {
        ws.close(code, reason);
      },
      serializeAttachment(obj) {
        attachment = JSON.parse(JSON.stringify(obj));
      },
      deserializeAttachment() {
        return attachment ? JSON.parse(JSON.stringify(attachment)) : null;
      },
    };
    const localEnv = {
      ALLOWED_ORIGINS: doRoute.origin,
      HOST_ALLOWED_ORIGINS: doRoute.origin,
    };
    ws.doBridge = { ctx, doWs, env: localEnv };
    class LocalPair {
      constructor() {
        this[0] = null;
        this[1] = doWs;
      }
    }
    const upgradeReq = new Request(doRoute.url.toString(), {
      method: "GET",
      headers: {
        Upgrade: "websocket",
        Origin: doRoute.origin,
      },
    });
    let doQueue = handleRoomFetch(ctx, localEnv, upgradeReq, {
      WebSocketPair: LocalPair,
      createUpgradeResponse: () => ({ status: 101 }),
    })
      .then((res) => {
        if (res.status !== 101) {
          ws.close(1008, "Signaling rejected");
        }
      })
      .catch(() => {
        ws.close(1011, "Signaling error");
      });

    function dispatchTextMessage(rawText) {
      if (!ws.doBridge) return;
      const { ctx: curCtx, doWs: curDoWs, env: curEnv } = ws.doBridge;
      doQueue = doQueue
        .then(() => {
          if (!closed && ws.doBridge) {
            return handleRoomMessage(curCtx, curEnv, curDoWs, rawText);
          }
        })
        .catch(() => {});
    }

    function processBuffer() {
      while (!closed) {
        if (buf.length < 2) return;
        const b0 = buf[0];
        const b1 = buf[1];
        const fin = Boolean(b0 & 0x80);
        const rsv = b0 & 0x70;
        const opcode = b0 & 0x0f;
        const masked = Boolean(b1 & 0x80);
        let payloadLen = b1 & 0x7f;

        if (rsv !== 0 || !masked) {
          ws.close(1002, "Protocol error");
          return;
        }

        let offset = 2;
        if (payloadLen === 126) {
          if (buf.length < 4) return;
          payloadLen = buf.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (buf.length < 10) return;
          const bigLen = buf.readBigUInt64BE(2);
          if (bigLen > BigInt(SIGNAL_MAX_PAYLOAD)) {
            ws.close(1009, "Message too big");
            return;
          }
          payloadLen = Number(bigLen);
          offset = 10;
        }

        const isControl = opcode >= 0x8;
        if (isControl) {
          if (!fin || payloadLen > 125) {
            ws.close(1002, "Invalid control frame");
            return;
          }
        } else {
          if (payloadLen > SIGNAL_MAX_PAYLOAD) {
            ws.close(1009, "Message too big");
            return;
          }
          if (opcode === 0x2) {
            ws.close(1003, "Binary signaling frames unsupported");
            return;
          }
          if (opcode !== 0x0 && opcode !== 0x1) {
            ws.close(1002, "Unsupported opcode");
            return;
          }
          if (opcode === 0x0 && fragChunks === null) {
            ws.close(1002, "Unexpected continuation frame");
            return;
          }
          if (opcode === 0x1 && fragChunks !== null) {
            ws.close(1002, "Interleaved data frame");
            return;
          }
          if (opcode === 0x0 && !fin && payloadLen === 0) {
            ws.close(1009, "Empty non-FIN continuation frame");
            return;
          }
          if (opcode === 0x0 && fragChunks.length >= SIGNAL_MAX_FRAG_CHUNKS) {
            ws.close(1009, "Too many message fragments");
            return;
          }
          if (fragTotal + payloadLen > SIGNAL_MAX_PAYLOAD) {
            ws.close(1009, "Message too big");
            return;
          }
        }

        const frameTotal = offset + 4 + payloadLen;
        if (buf.length < frameTotal) return;

        const maskKey = buf.subarray(offset, offset + 4);
        const payload = Buffer.allocUnsafe(payloadLen);
        for (let i = 0; i < payloadLen; i++) {
          payload[i] = buf[offset + 4 + i] ^ maskKey[i & 3];
        }
        buf = buf.subarray(frameTotal);
        ws.isAlive = true;

        if (opcode === 0x9) {
          ws.sendRaw(0xA, payload);
          continue;
        }
        if (opcode === 0xA) continue;
        if (opcode === 0x8) {
          let code = 1000;
          if (payload.length >= 2) code = payload.readUInt16BE(0);
          ws.close(code, "");
          return;
        }

        if (opcode === 0x1) {
          if (fin) {
            dispatchTextMessage(payload.toString("utf8"));
          } else {
            fragChunks = [payload];
            fragTotal = payload.length;
          }
        } else if (opcode === 0x0) {
          fragChunks.push(payload);
          fragTotal += payload.length;
          if (fin) {
            const assembled = Buffer.concat(fragChunks, fragTotal);
            fragChunks = null;
            fragTotal = 0;
            dispatchTextMessage(assembled.toString("utf8"));
          }
        }
      }
    }

    socket.on("data", (chunk) => {
      if (closed) return;
      if (buf.length + chunk.length > SIGNAL_MAX_PAYLOAD + 256) {
        ws.close(1009, "Message too big");
        return;
      }
      buf = buf.length > 0 ? Buffer.concat([buf, chunk]) : chunk;
      processBuffer();
      if (!closed && buf.length > SIGNAL_MAX_PAYLOAD + 128) {
        ws.close(1009, "Message too big");
      }
    });

    socket.on("end", () => ws.terminate());
    socket.on("close", () => {
      if (!closed) {
        closed = true;
        handleDisconnect(ws);
      }
    });
    socket.on("error", () => {
      if (!closed) {
        closed = true;
        handleDisconnect(ws);
      }
    });

    if (initialHead && initialHead.length > 0) {
      buf = Buffer.from(initialHead);
      processBuffer();
    }
  }

  httpServer.on("upgrade", (req, socket, head) => {
    let url;
    try {
      url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    } catch {
      rejectUpgrade(socket, 400, "Bad Request");
      return;
    }

    if (url.pathname !== "/__signal") {
      rejectUpgrade(socket, 404, "Not Found");
      return;
    }

    const boundAddr = httpServer.address();
    const effectivePort =
      boundAddr && typeof boundAddr === "object" && Number.isFinite(boundAddr.port)
        ? boundAddr.port
        : port;

    if (!isAllowedSignalOrigin(req.headers.origin, req.headers.host, host, effectivePort)) {
      rejectUpgrade(socket, 403, "Forbidden", "Forbidden origin");
      return;
    }

    const upgradeHdr = String(req.headers.upgrade || "").trim().toLowerCase();
    const connTokens = String(req.headers.connection || "")
      .toLowerCase()
      .split(",")
      .map((s) => s.trim());
    const wsVersion = String(req.headers["sec-websocket-version"] || "").trim();
    const wsKey = req.headers["sec-websocket-key"];

    if (
      req.method !== "GET" ||
      upgradeHdr !== "websocket" ||
      !connTokens.includes("upgrade") ||
      wsVersion !== "13" ||
      !isValidWebSocketKey(wsKey)
    ) {
      rejectUpgrade(socket, 400, "Bad Request");
      return;
    }

    if (sockets.size >= SIGNAL_MAX_SOCKETS) {
      rejectUpgrade(socket, 503, "Service Unavailable", "Too many signaling connections");
      return;
    }

    const doRoute = parseDevSignalDoRoute(url, req.headers.origin);
    if (!doRoute.ok) {
      rejectUpgrade(socket, 400, "Bad Request", doRoute.error);
      return;
    }

    const accept = crypto
      .createHash("sha1")
      .update(wsKey.trim() + WS_GUID)
      .digest("base64");

    socket.setNoDelay(true);
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );

    createWsConnection(socket, head, doRoute);
  });

  const heartbeat = setInterval(() => {
    for (const ws of Array.from(sockets)) {
      if (!ws.isAlive) {
        ws.terminate();
        continue;
      }
      ws.isAlive = false;
      ws.sendRaw(0x9, Buffer.alloc(0));
    }
  }, SIGNAL_HEARTBEAT_MS);
  heartbeat.unref();

  httpServer.on("close", () => {
    clearInterval(heartbeat);
    for (const ctx of localDoContexts.values()) {
      ctx.destroy();
    }
    localDoContexts.clear();
    for (const ws of Array.from(sockets)) {
      ws.terminate();
    }
  });
}
