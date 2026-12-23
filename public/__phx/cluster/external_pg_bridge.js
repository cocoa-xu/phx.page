// ============================================================================
// External Database BYODB Bridge (Neon Serverless / PG-over-WSS)
// ============================================================================
// Phase 4: Terminates PostgreSQL v3.0 SCRAM-SHA-256 authentication in host
// browser RAM over wss:// so cloud DB passwords NEVER enter the guest VM,
// OPFS, /tmp/phx_env.sh, or Signal Worker DO storage. Enforces pinned
// allowedAuth (default ["scram-sha-256"]), SSRF host guard, sandbox origin
// block, charter externalTargetHash pinning, and per-node host confirmation.

import { computeExternalTargetHash } from "./core/db_charter.js";
import { sha512Hex } from "./crypto_identity.js";
import { MESH_MSG_DB_EXTERNAL_SECRET } from "./mesh_codec.js";
import {
  buildPgErrorPacket,
  buildStartupPacket,
  createBufferedByteReader,
  readPgClientStartup,
  rewriteAppStartupParams,
  terminatePgBackendAuth,
} from "./pg_wire_scram.js";

const PRIVATE_HOST_RE = /^(localhost|127\.|10\.|192\.168\.|169\.254\.|0\.|\[::1\]|\[fe80:|\[fc|\[fd)/i;
const RFC1918_172_RE = /^172\.(1[6-9]|2\d|3[01])\./;

export function validateExternalWssUrl(rawUrl, { allowLocalhostForTest = false } = {}) {
  let u;
  try { u = new URL(String(rawUrl || "").trim()); } catch { return { ok: false, error: "Invalid WebSocket URL" }; }
  if (u.protocol !== "wss:" && !(allowLocalhostForTest && u.protocol === "ws:")) {
    return { ok: false, error: "External database URL must use wss://" };
  }
  const host = (u.hostname || "").toLowerCase();
  if (!host) return { ok: false, error: "External database host is required" };
  if (!allowLocalhostForTest && (PRIVATE_HOST_RE.test(host) || RFC1918_172_RE.test(host) || host.endsWith(".local") || host.endsWith(".internal"))) {
    return { ok: false, error: "Private or loopback hosts are blocked for External DB" };
  }
  return { ok: true, url: u.toString(), host };
}

function wrapWebSocketAsDuplex(ws) {
  let rxCtrl = null;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    try { ws.close(); } catch {}
    try { rxCtrl?.close(); } catch {}
  };
  const readable = new ReadableStream({
    start(controller) {
      rxCtrl = controller;
      ws.onmessage = (ev) => {
        if (closed) return;
        const data = ev?.data;
        if (data instanceof Uint8Array) controller.enqueue(data);
        else if (data instanceof ArrayBuffer) controller.enqueue(new Uint8Array(data));
        else if (ArrayBuffer.isView(data)) controller.enqueue(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
      };
      ws.onclose = () => { closed = true; try { controller.close(); } catch {} };
      ws.onerror = () => { closed = true; try { controller.error(new Error("External DB WebSocket error")); } catch {} };
    },
    cancel() { close(); },
  });
  const writable = new WritableStream({
    write(chunk) {
      if (closed || ws.readyState !== 1) throw new Error("External DB WebSocket not open");
      ws.send(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk));
    },
    close() { close(); },
    abort() { close(); },
  });
  return { readable, writable, close };
}

function openWebSocket(WsCtor, url, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const ws = new WsCtor(url);
    ws.binaryType = "arraybuffer";
    const timer = setTimeout(() => {
      try { ws.close(); } catch {}
      reject(new Error("External DB WebSocket connection timed out"));
    }, timeoutMs);
    timer.unref?.();
    ws.onopen = () => { clearTimeout(timer); resolve(ws); };
    ws.onerror = () => { clearTimeout(timer); reject(new Error("Failed connecting to External DB WebSocket")); };
  });
}

export function createExternalPgBridge({
  WebSocketImpl = null,
  getClusterId,
  getCharter,
  getMesh,
  isSandboxOrigin = () => false,
  allowLocalhostForTest = false,
  onStateChange = null,
  log = () => {},
} = {}) {
  let config = null; // { wssUrl, host, username, dbName, password, allowedAuth }
  let hostConfirmed = false;
  let lastError = "";
  const activeClosers = new Set();

  const resolveWsCtor = () => WebSocketImpl || globalThis.WebSocket;

  function closeAllActive() {
    for (const fn of Array.from(activeClosers)) {
      activeClosers.delete(fn);
      try { fn(); } catch {}
    }
  }

  function broadcastSecretToPeers() {
    const mesh = getMesh?.();
    const cid = getClusterId?.();
    if (!mesh || !cid || !config) return;
    mesh.broadcastDbJson?.(MESH_MSG_DB_EXTERNAL_SECRET, {
      clusterId: cid,
      wssUrl: config.wssUrl,
      username: config.username,
      dbName: config.dbName,
      password: config.password,
      allowedAuth: config.allowedAuth,
    });
  }

  async function configureExternalDb({
    wssUrl,
    username,
    dbName,
    password,
    allowedAuth = ["scram-sha-256"],
    signAndPublishCharter,
  }) {
    if (isSandboxOrigin?.()) {
      throw new Error("External database credentials are blocked in untrusted sandbox mode");
    }
    const urlCheck = validateExternalWssUrl(wssUrl, { allowLocalhostForTest });
    if (!urlCheck.ok) throw new Error(urlCheck.error);
    if (typeof username !== "string" || !username.trim()) throw new Error("Database username is required");
    if (typeof dbName !== "string" || !dbName.trim()) throw new Error("Database name is required");
    if (typeof password !== "string" || !password) throw new Error("Database password is required");

    const cid = getClusterId?.();
    if (!cid) throw new Error("Connect to a cluster before configuring External DB");
    const cleanAuth = Array.isArray(allowedAuth) && allowedAuth.length > 0 ? allowedAuth.slice() : ["scram-sha-256"];
    const targetHash = computeExternalTargetHash(sha512Hex, {
      clusterId: cid,
      wssUrl: urlCheck.url,
      username: username.trim(),
      dbName: dbName.trim(),
      allowedAuth: cleanAuth,
    });

    config = {
      wssUrl: urlCheck.url,
      host: urlCheck.host,
      username: username.trim(),
      dbName: dbName.trim(),
      password,
      allowedAuth: cleanAuth,
    };
    hostConfirmed = true;
    lastError = "";

    await signAndPublishCharter({
      mode: "external",
      engine: "postgres",
      dbName: config.dbName,
      eligibleRoles: ["control", "db", "web"],
      eligibleNodeIds: [],
      syncPolicy: "async",
      syncDegradePolicy: "manual_warn",
      autoFailover: false,
      externalTargetHash: targetHash,
      externalAllowedAuth: cleanAuth,
    });
    broadcastSecretToPeers();
    onStateChange?.();
    return { ok: true, targetHash };
  }

  function handleMeshDbFrame(frame) {
    if (!frame || frame.msgType !== MESH_MSG_DB_EXTERNAL_SECRET || !frame.data) return;
    if (isSandboxOrigin?.()) return;
    const d = frame.data;
    const cid = getClusterId?.();
    const charter = getCharter?.();
    if (!cid || d.clusterId !== cid || !charter || charter.mode !== "external") return;
    const urlCheck = validateExternalWssUrl(d.wssUrl, { allowLocalhostForTest });
    if (!urlCheck.ok) return;
    const allowedAuth = Array.isArray(d.allowedAuth) && d.allowedAuth.length > 0 ? d.allowedAuth : ["scram-sha-256"];
    const expectedHash = computeExternalTargetHash(sha512Hex, {
      clusterId: cid,
      wssUrl: urlCheck.url,
      username: String(d.username || ""),
      dbName: String(d.dbName || ""),
      allowedAuth,
    });
    if (charter.externalTargetHash && expectedHash !== charter.externalTargetHash) {
      log("[external-db] Rejected external DB secret with mismatched charter hash");
      return;
    }
    config = {
      wssUrl: urlCheck.url,
      host: urlCheck.host,
      username: String(d.username || ""),
      dbName: String(d.dbName || ""),
      password: String(d.password || ""),
      allowedAuth,
    };
    // Require explicit per-node user confirmation before dialing external host
    hostConfirmed = false;
    onStateChange?.();
  }

  async function connect() {
    if (!config || !hostConfirmed) throw new Error("External DB host confirmation required");
    const WsCtor = resolveWsCtor();
    if (!WsCtor) throw new Error("WebSocket is not available");
    // Probe connectivity & SCRAM-SHA-256 auth immediately
    const ws = await openWebSocket(WsCtor, config.wssUrl);
    const up = wrapWebSocketAsDuplex(ws);
    try {
      const upWriter = up.writable.getWriter();
      const upReader = up.readable.getReader();
      await upWriter.write(buildStartupPacket({ user: config.username, database: config.dbName }));
      const sinkWriter = new WritableStream({ write() {} }).getWriter();
      const auth = await terminatePgBackendAuth({
        upstreamBufReader: createBufferedByteReader(upReader),
        upstreamWriter: upWriter,
        clientWriter: sinkWriter,
        password: config.password,
        allowedAuth: config.allowedAuth,
      });
      if (!auth.ok) throw new Error(auth.error || "External PostgreSQL authentication failed");
      lastError = "";
      return { ok: true };
    } finally {
      up.close();
    }
  }

  async function handleLocalAppConn(clientConn) {
    if (!config || !hostConfirmed) {
      try {
        const w = clientConn.writable.getWriter();
        await w.write(buildPgErrorPacket("57P03", "External database is not confirmed")).catch(() => {});
        await w.close().catch(() => {});
      } catch {}
      try { clientConn.close?.(); } catch {}
      return;
    }

    let up = null;
    let clientReader = null;
    let clientWriter = null;
    let upReader = null;
    let upWriter = null;
    let closed = false;
    const closeBoth = () => {
      if (closed) return;
      closed = true;
      try { clientReader?.cancel?.().catch(() => {}); } catch {}
      try { upReader?.cancel?.().catch(() => {}); } catch {}
      try { clientWriter?.close?.().catch(() => {}); } catch {}
      try { upWriter?.close?.().catch(() => {}); } catch {}
      try { clientConn.close?.(); } catch {}
      try { up?.close?.(); } catch {}
    };
    activeClosers.add(closeBoth);

    try {
      clientReader = clientConn.readable.getReader();
      clientWriter = clientConn.writable.getWriter();
      const cliBuf = createBufferedByteReader(clientReader);
      const startup = await readPgClientStartup(cliBuf, clientWriter);
      if (closed || startup.kind !== "startup" || startup.params.replication) {
        if (startup.kind === "startup" && startup.params.replication) {
          await clientWriter.write(buildPgErrorPacket("28000", "Replication not supported over External DB")).catch(() => {});
        }
        closeBoth();
        return;
      }

      const ws = await openWebSocket(resolveWsCtor(), config.wssUrl);
      if (closed) { try { ws.close(); } catch {} return; }
      up = wrapWebSocketAsDuplex(ws);
      upReader = up.readable.getReader();
      upWriter = up.writable.getWriter();

      const rewritten = rewriteAppStartupParams(startup.params, {
        user: config.username,
        database: config.dbName,
      });
      await upWriter.write(buildStartupPacket(rewritten));

      const upBuf = createBufferedByteReader(upReader);
      const authRes = await terminatePgBackendAuth({
        upstreamBufReader: upBuf,
        upstreamWriter: upWriter,
        clientWriter,
        password: config.password,
        allowedAuth: config.allowedAuth,
      });
      if (!authRes.ok || closed) {
        if (!authRes.ok && !closed) {
          await clientWriter.write(buildPgErrorPacket("28P01", authRes.error || "External auth failed")).catch(() => {});
        }
        closeBoth();
        return;
      }

      const upRem = upBuf.takeRemainder();
      if (upRem.byteLength > 0) await clientWriter.write(upRem);
      const cliRem = cliBuf.takeRemainder();
      if (cliRem.byteLength > 0) await upWriter.write(cliRem);

      const pump = async (src, dst) => {
        try {
          while (!closed) {
            const { value, done } = await src.read();
            if (done) break;
            if (value?.byteLength) await dst.write(value);
          }
        } catch {}
        closeBoth();
      };
      await Promise.allSettled([pump(clientReader, upWriter), pump(upReader, clientWriter)]);
    } catch (err) {
      lastError = err?.message || String(err);
      closeBoth();
    } finally {
      activeClosers.delete(closeBoth);
      closeBoth();
    }
  }

  return {
    configureExternalDb,
    handleMeshDbFrame,
    connect,
    handleLocalAppConn,
    confirmHost: () => { hostConfirmed = true; onStateChange?.(); },
    clear: () => { closeAllActive(); config = null; hostConfirmed = false; lastError = ""; },
    getSnapshot: () => ({
      configured: Boolean(config),
      wssUrl: config?.wssUrl || "",
      host: config?.host || "",
      username: config?.username || "",
      dbName: config?.dbName || "",
      allowedAuth: config?.allowedAuth ? [...config.allowedAuth] : ["scram-sha-256"],
      hostConfirmed,
      pendingHostConfirmation: Boolean(config && !hostConfirmed),
      lastError,
    }),
  };
}
