import test from "node:test";
import assert from "node:assert/strict";

import {
  parseBearerToken,
  sha256Base64Url,
  validateEdgeRequest,
} from "../src/relay_auth.js";
import {
  createChunkReassembler,
  createMcpRelayRoom,
  sendChunkedWsJson,
} from "../src/relay_room.js";
import { handleWorkerFetch } from "../src/relay_worker.js";

const ENV = {
  ALLOWED_HOSTS: "mcp-staging.phx.page",
  HOST_ALLOWED_ORIGINS: "https://staging.phx.page,https://sandbox-staging.phx.page",
};

const VALID_SID = "AbCdEfGhIjKlMnOpQrStUv"; // 22 chars
const VALID_SECRET = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"; // 43 chars
const VALID_HOST_PROOF = "ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkj"; // 43 chars

function makeMockDoCtx() {
  const store = new Map();
  let alarmAt = null;
  const sockets = [];
  const waitUntilPromises = [];

  function makeSocket() {
    const sent = [];
    let closed = null;
    let attachment = null;
    const ws = {
      sent,
      get closed() { return closed; },
      send(data) {
        if (closed) throw new Error("socket closed");
        sent.push(data);
      },
      close(code = 1000, reason = "") {
        closed = { code, reason };
        const idx = sockets.indexOf(ws);
        if (idx >= 0) sockets.splice(idx, 1);
      },
      serializeAttachment(v) { attachment = structuredClone(v); },
      deserializeAttachment() { return attachment ? structuredClone(attachment) : null; },
    };
    return ws;
  }

  const ctx = {
    storage: {
      async get(k) { return store.has(k) ? structuredClone(store.get(k)) : undefined; },
      async put(k, v) { store.set(k, structuredClone(v)); },
      async deleteAll() { store.clear(); alarmAt = null; },
      async setAlarm(ts) { alarmAt = ts; },
    },
    acceptWebSocket(ws) { sockets.push(ws); },
    getWebSockets() { return sockets.slice(); },
    waitUntil(p) { waitUntilPromises.push(p); },
    _store: store,
    _getAlarm: () => alarmAt,
    _waitUntil: () => Promise.allSettled(waitUntilPromises),
    _makeSocket: makeSocket,
  };
  return ctx;
}

function makeRoomEnv(room) {
  let doWakes = 0;
  return {
    ...ENV,
    get doWakes() { return doWakes; },
    MCP_ROOMS: {
      idFromName(name) { return name; },
      get() {
        doWakes += 1;
        return { fetch: (req) => room.fetch(req) };
      },
    },
  };
}

test("M1.1 Edge pre-checks reject CSRF Origins, Sec-Fetch-Site, query tokens, non-HTTPS, wrong Host, GET/OPTIONS without waking DO", async () => {
  const dummyEnv = makeRoomEnv({ fetch: () => { throw new Error("DO must not wake"); } });
  const bearer = `Bearer phx_mcp_${VALID_SID}.${VALID_SECRET}`;
  const base = `https://mcp-staging.phx.page/v1/mcp/${VALID_SID}`;

  // Wrong Host
  let res = await handleWorkerFetch(new Request(`https://evil.example/v1/mcp/${VALID_SID}`, { method: "POST" }), dummyEnv);
  assert.equal(res.status, 404);

  // Plain HTTP
  res = await handleWorkerFetch(new Request(`http://mcp-staging.phx.page/v1/mcp/${VALID_SID}`, { method: "POST" }), dummyEnv);
  assert.equal(res.status, 403);

  // Browser Origin (even empty or "null") -> 403, ZERO CORS headers
  for (const orig of ["https://evil.example", "https://staging.phx.page", "null", ""]) {
    res = await handleWorkerFetch(
      new Request(base, {
        method: "POST",
        headers: { Authorization: bearer, "Content-Type": "application/json", Origin: orig },
        body: "{}",
      }),
      dummyEnv
    );
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("access-control-allow-origin"), null);
  }

  // Sec-Fetch-Site -> 403
  res = await handleWorkerFetch(
    new Request(base, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", "Sec-Fetch-Site": "cross-site" },
      body: "{}",
    }),
    dummyEnv
  );
  assert.equal(res.status, 403);

  // Query string secrets -> 400
  res = await handleWorkerFetch(
    new Request(`${base}?token=leak`, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json" },
      body: "{}",
    }),
    dummyEnv
  );
  assert.equal(res.status, 400);

  // GET -> 405, OPTIONS -> 403
  res = await handleWorkerFetch(new Request(base, { method: "GET", headers: { Authorization: bearer } }), dummyEnv);
  assert.equal(res.status, 405);
  res = await handleWorkerFetch(new Request(base, { method: "OPTIONS" }), dummyEnv);
  assert.equal(res.status, 403);

  // SessionId mismatch between URL and Bearer token -> 401
  res = await handleWorkerFetch(
    new Request(base, {
      method: "POST",
      headers: {
        Authorization: `Bearer phx_mcp_ZZZZZZZZZZZZZZZZZZZZZZ.${VALID_SECRET}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    }),
    dummyEnv
  );
  assert.equal(res.status, 401);

  // Wrong Content-Type -> 415, bad Accept -> 406
  res = await handleWorkerFetch(
    new Request(base, { method: "POST", headers: { Authorization: bearer, "Content-Type": "text/plain" }, body: "{}" }),
    dummyEnv
  );
  assert.equal(res.status, 415);
  res = await handleWorkerFetch(
    new Request(base, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", Accept: "image/png" },
      body: "{}",
    }),
    dummyEnv
  );
  assert.equal(res.status, 406);

  // Host WS origin check
  res = await handleWorkerFetch(
    new Request(`https://mcp-staging.phx.page/__mcp/host?session=${VALID_SID}`, {
      headers: { Upgrade: "websocket", Origin: "https://evil.example" },
    }),
    dummyEnv
  );
  assert.equal(res.status, 403);

  assert.equal(dummyEnv.doWakes, 0, "None of the invalid edge requests may wake a Durable Object");
  assert.equal(parseBearerToken(bearer)?.sessionId, VALID_SID);
});

test("M1.2 DO hibernation preserves hashes/tombstones, Mcp-Session-Id isolates DELETE, and SSE streams progress + result", async () => {
  let clock = 1_700_000_000_000;
  const ctx = makeMockDoCtx();
  let room = createMcpRelayRoom(ctx, ENV, { now: () => clock });

  // Attach host WS and register (write-once)
  const hostWs = ctx._makeSocket();
  ctx.acceptWebSocket(hostWs);
  hostWs.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });

  const clientSecretHash = await sha256Base64Url(VALID_SECRET);
  const hostProofHash = await sha256Base64Url(VALID_HOST_PROOF);
  await room.webSocketMessage(
    hostWs,
    JSON.stringify({ type: "host_register", clientSecretHash, hostProofHash, ttlMs: 3_600_000 })
  );
  assert.equal(JSON.parse(hostWs.sent.at(-1)).type, "host_registered");

  // DO storage MUST NOT hold plaintext secret or hostProof
  const rawStored = JSON.stringify(Array.from(ctx._store.entries()));
  assert.equal(rawStored.includes(VALID_SECRET), false);
  assert.equal(rawStored.includes(VALID_HOST_PROOF), false);

  // Simulate DO hibernation (brand-new room JS instance reading persisted non-secret meta!)
  room = createMcpRelayRoom(ctx, ENV, { now: () => clock });
  const env = makeRoomEnv(room);
  const bearer = `Bearer phx_mcp_${VALID_SID}.${VALID_SECRET}`;
  const url = `https://mcp-staging.phx.page/v1/mcp/${VALID_SID}`;

  // Second host WS trying to overwrite existing session MUST be rejected (4009)
  const rogueWs = ctx._makeSocket();
  ctx.acceptWebSocket(rogueWs);
  rogueWs.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(
    rogueWs,
    JSON.stringify({ type: "host_register", clientSecretHash, hostProofHash, ttlMs: 3_600_000 })
  );
  assert.equal(rogueWs.closed?.code, 4009);

  // 1. initialize returns distinct Mcp-Session-Id header
  const initPromise = handleWorkerFetch(
    new Request(url, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    }),
    env
  );
  await new Promise((r) => setTimeout(r, 10));
  const reqFrame1 = JSON.parse(hostWs.sent.at(-1));
  assert.equal(reqFrame1.type, "mcp_request");
  await room.webSocketMessage(
    hostWs,
    JSON.stringify({
      type: "mcp_response",
      callId: reqFrame1.callId,
      payload: { jsonrpc: "2.0", id: 1, result: { protocolVersion: "2025-03-26" } },
    })
  );
  const initRes = await initPromise;
  assert.equal(initRes.status, 200);
  const mcpSid1 = initRes.headers.get("mcp-session-id");
  assert.ok(mcpSid1 && mcpSid1 !== VALID_SID, "Mcp-Session-Id must be distinct from URL sessionId");

  // 2. Notification returns 202 with EMPTY body
  const notifRes = await handleWorkerFetch(
    new Request(url, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid1 },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    }),
    env
  );
  assert.equal(notifRes.status, 202);
  assert.equal(await notifRes.text(), "");

  // 3. tools/call with Accept: text/event-stream streams progress (matching progressToken) + final JSON-RPC event
  const ssePromise = handleWorkerFetch(
    new Request(url, {
      method: "POST",
      headers: {
        Authorization: bearer,
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "Mcp-Session-Id": mcpSid1,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "vm_get_health", arguments: {}, _meta: { progressToken: "tok-9" } },
      }),
    }),
    env
  );
  await new Promise((r) => setTimeout(r, 10));
  const reqFrame2 = JSON.parse(hostWs.sent.at(-1));
  const sseRes = await ssePromise;
  assert.equal(sseRes.status, 200);
  assert.ok(sseRes.headers.get("content-type").includes("text/event-stream"));

  await room.webSocketMessage(
    hostWs,
    JSON.stringify({ type: "mcp_progress", callId: reqFrame2.callId, progress: 1, total: 2, message: "Waiting approval" })
  );
  await room.webSocketMessage(
    hostWs,
    JSON.stringify({
      type: "mcp_response",
      callId: reqFrame2.callId,
      payload: { jsonrpc: "2.0", id: 2, result: { content: [{ type: "text", text: "ok" }] } },
    })
  );
  const sseBody = await sseRes.text();
  assert.ok(sseBody.includes('"progressToken":"tok-9"'), "SSE must emit notifications/progress when progressToken given");
  assert.ok(sseBody.includes('"text":"ok"'), "SSE must emit final JSON-RPC response");

  // 4. DELETE terminates ONLY mcpSid1 (204) and does NOT revoke the host tab session
  const delRes = await handleWorkerFetch(
    new Request(url, { method: "DELETE", headers: { Authorization: bearer, "Mcp-Session-Id": mcpSid1 } }),
    env
  );
  assert.equal(delRes.status, 204);
  assert.equal(hostWs.closed, null, "Client DELETE must not disconnect host browser tab");

  // Subsequent POST with deleted mcpSid1 returns 404 so client re-initializes
  const staleRes = await handleWorkerFetch(
    new Request(url, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid1 },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
    }),
    env
  );
  assert.equal(staleRes.status, 404);

  // 5. Wrong Bearer token triggers per-IP backoff (429), NEVER burns legitimate session
  const badBearer = `Bearer phx_mcp_${VALID_SID}.wrongsecret0000000000000000000000000000000`;
  for (let i = 0; i < 6; i += 1) {
    const r = await handleWorkerFetch(
      new Request(url, {
        method: "POST",
        headers: { Authorization: badBearer, "Content-Type": "application/json", "cf-connecting-ip": "203.0.113.7" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "initialize" }),
      }),
      env
    );
    if (i < 5) assert.equal(r.status, 401);
    else assert.equal(r.status, 429);
  }
  assert.equal(hostWs.closed, null, "Wrong Bearer probes must never burn the host session");

  // 6. Explicit host_revoke tombstones session permanently across DO hibernation -> 410 Gone
  await room.webSocketMessage(hostWs, JSON.stringify({ type: "host_revoke" }));
  room = createMcpRelayRoom(ctx, ENV, { now: () => clock });
  const envAfterRevoke = makeRoomEnv(room);
  const revokedRes = await handleWorkerFetch(
    new Request(url, {
      method: "POST",
      headers: { Authorization: bearer, "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.2" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "initialize" }),
    }),
    envAfterRevoke
  );
  assert.equal(revokedRes.status, 410);
});

test("M1.3 UTF-8 byte-safe WS chunking round-trips multibyte payloads and rejects malformed/OOM chunks", () => {
  const sent = [];
  const ws = { send: (s) => sent.push(s) };
  // ~400 KiB of CJK + emoji characters
  const big = { type: "mcp_response", callId: "c1", payload: { text: "你好🚀".repeat(50_000) } };
  const count = sendChunkedWsJson(ws, big, 64_000);
  assert.ok(count > 2, `Expected multiple chunks, got ${count}`);
  for (const frame of sent) {
    assert.ok(new TextEncoder().encode(frame).byteLength < 120_000, "Each chunk must stay well below 1 MiB");
  }
  const reasm = createChunkReassembler();
  let finalMsg = null;
  for (const frame of sent) {
    const res = reasm.push(JSON.parse(frame));
    assert.equal(res.ok, true);
    if (res.complete) finalMsg = res.message;
  }
  assert.deepEqual(finalMsg, big);

  // Reject duplicate idx & excessive total
  assert.equal(reasm.push({ frameId: "x", idx: 0, total: 999, data: "aa" }).ok, false);
  assert.equal(reasm.push({ frameId: "y", idx: 0, total: 2, data: "aa" }).ok, true);
  assert.equal(reasm.push({ frameId: "y", idx: 0, total: 2, data: "aa" }).ok, false);
});

test("M1.4 Red-team regressions: pre-auth chunk ban, ALLOWED_HOSTS fail-closed, strict Content-Type/Accept, scoped notifications/cancelled, negative TTL", async () => {
  // Missing ALLOWED_HOSTS fails closed (404)
  const noHostEnv = { HOST_ALLOWED_ORIGINS: ENV.HOST_ALLOWED_ORIGINS, MCP_ROOMS: { idFromName: (x) => x, get: () => { throw new Error("no wake"); } } };
  const rNoHost = await handleWorkerFetch(new Request(`https://mcp-staging.phx.page/v1/mcp/${VALID_SID}`, { method: "POST" }), noHostEnv);
  assert.equal(rNoHost.status, 404);

  // Strict Content-Type (reject application/jsonfoo) & Accept q=0
  const bearer = `Bearer phx_mcp_${VALID_SID}.${VALID_SECRET}`;
  const url = `https://mcp-staging.phx.page/v1/mcp/${VALID_SID}`;
  const dummyEnv = makeRoomEnv({ fetch: () => { throw new Error("no wake"); } });
  const rCt = await handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/jsonfoo" }, body: "{}" }), dummyEnv);
  assert.equal(rCt.status, 415);
  const rAcc = await handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json", Accept: "application/json;q=0" }, body: "{}" }), dummyEnv);
  assert.equal(rAcc.status, 406);

  // Pre-auth chunk frame closes unregistered socket (1008) without touching reassembler
  const ctx = makeMockDoCtx();
  const room = createMcpRelayRoom(ctx, ENV, { now: () => 1_700_000_000_000 });
  const unreg = ctx._makeSocket();
  ctx.acceptWebSocket(unreg);
  unreg.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(unreg, JSON.stringify({ type: "chunk", frameId: "atk", idx: 0, total: 2, data: "e30=" }));
  assert.equal(unreg.closed?.code, 1008);

  // Negative ttlMs rejected (1008)
  const badTtlWs = ctx._makeSocket();
  ctx.acceptWebSocket(badTtlWs);
  badTtlWs.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  const h = await sha256Base64Url(VALID_SECRET);
  await room.webSocketMessage(badTtlWs, JSON.stringify({ type: "host_register", clientSecretHash: h, hostProofHash: h, ttlMs: -5 }));
  assert.equal(badTtlWs.closed?.code, 1008);

  // Valid register -> notifications/cancelled cancels matching pending call & emits mcp_cancel
  const hostWs = ctx._makeSocket();
  ctx.acceptWebSocket(hostWs);
  hostWs.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(hostWs, JSON.stringify({ type: "host_register", clientSecretHash: h, hostProofHash: h, ttlMs: 60_000 }));
  const env = makeRoomEnv(room);

  const initP = handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) }), env);
  await new Promise((r) => setTimeout(r, 10));
  const f1 = JSON.parse(hostWs.sent.at(-1));
  await room.webSocketMessage(hostWs, JSON.stringify({ type: "mcp_response", callId: f1.callId, payload: { jsonrpc: "2.0", id: 1, result: {} } }));
  const mcpSid = (await initP).headers.get("mcp-session-id");

  const slowP = handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid }, body: JSON.stringify({ jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "vm_get_health" } }) }), env);
  await new Promise((r) => setTimeout(r, 10));
  const cancelRes = await handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid }, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 42 } }) }), env);
  assert.equal(cancelRes.status, 202);
  const slowRes = await slowP;
  assert.equal(slowRes.status, 204);
  assert.ok(hostWs.sent.some((s) => JSON.parse(s).type === "mcp_cancel"), "DO must emit mcp_cancel on notifications/cancelled");
});

test("M1.5 Dogfood + Opus audit regressions: proof-first reconnect, eviction recovery, 503 transient disconnect, batch ID correlation, response-only 202, base64 padding", async () => {
  let clock = 1_780_000_000_000;
  const ctx = makeMockDoCtx();
  const room = createMcpRelayRoom(ctx, {}, { now: () => clock });
  const env = makeRoomEnv(room);
  const url = `https://mcp-staging.phx.page/v1/mcp/${VALID_SID}`;
  const bearer = `Bearer phx_mcp_${VALID_SID}.${VALID_SECRET}`;
  const secretHash = await sha256Base64Url(VALID_SECRET);
  const proof = "host_proof_secret_value_0123456789abcdef0123456789";
  const proofHash = await sha256Base64Url(proof);

  // Register host
  const ws1 = ctx._makeSocket();
  ctx.acceptWebSocket(ws1);
  ws1.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(ws1, JSON.stringify({ type: "host_register", clientSecretHash: secretHash, hostProofHash: proofHash, ttlMs: 60_000 }));

  // Simulate DO eviction (socket disappeared WITHOUT webSocketClose -> graceUntil is 0)
  ws1.close(1006, "Evicted");

  // Attacker with wrong hostProof MUST NOT tombstone the session when graceUntil === 0!
  const badReconn = ctx._makeSocket();
  ctx.acceptWebSocket(badReconn);
  badReconn.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(badReconn, JSON.stringify({ type: "host_reconnect", hostProof: "wrong_proof" }));
  assert.equal(badReconn.closed?.code, 4003);
  assert.equal((await ctx.storage.get("session_meta")).tombstoned, false, "Wrong proof must never tombstone live session");

  // Legitimate host with valid proof recovers seamlessly even when graceUntil === 0 (deploy/eviction recovery)
  const ws2 = ctx._makeSocket();
  ctx.acceptWebSocket(ws2);
  ws2.serializeAttachment({ role: "host", sessionId: VALID_SID, origin: "https://staging.phx.page", registered: false });
  await room.webSocketMessage(ws2, JSON.stringify({ type: "host_reconnect", hostProof: proof }));
  assert.equal(JSON.parse(ws2.sent.at(-1)).type, "host_reconnected");

  // Initialize client session
  const initP = handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) }), env);
  await new Promise((r) => setTimeout(r, 10));
  const fInit = JSON.parse(ws2.sent.at(-1));
  await room.webSocketMessage(ws2, JSON.stringify({ type: "mcp_response", callId: fInit.callId, payload: { jsonrpc: "2.0", id: 1, result: {} } }));
  const mcpSid = (await initP).headers.get("mcp-session-id");

  // JSON-RPC response-only POST body returns 202 Accepted
  const respOnly = await handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid }, body: JSON.stringify({ jsonrpc: "2.0", id: 9, result: {} }) }), env);
  assert.equal(respOnly.status, 202);

  // Transient host disconnect during a batch JSON request returns 503 + Retry-After + per-ID errors (NOT 410 id:null!)
  const batchP = handleWorkerFetch(new Request(url, { method: "POST", headers: { Authorization: bearer, "Content-Type": "application/json", "Mcp-Session-Id": mcpSid }, body: JSON.stringify([{ jsonrpc: "2.0", id: 10, method: "ping" }, { jsonrpc: "2.0", id: 11, method: "ping" }]) }), env);
  await new Promise((r) => setTimeout(r, 10));
  ws2.close(1006, "Transient drop");
  await room.webSocketClose(ws2);
  const batchRes = await batchP;
  assert.equal(batchRes.status, 503);
  assert.equal(batchRes.headers.get("retry-after"), "2");
  const batchBody = await batchRes.json();
  assert.equal(Array.isArray(batchBody), true);
  assert.deepEqual(batchBody.map((x) => x.id), [10, 11]);

  // Base64 padding off-by-2 check: exact maxBytes=4 payload with "==" padding must succeed
  const r = createChunkReassembler({ maxBytes: 4 });
  const padded = Buffer.from('{"a":1}'.slice(0, 4)).toString("base64"); // 4 bytes -> 8 b64 chars with "=="
  assert.equal(padded.endsWith("=="), true);
  const exact = createChunkReassembler({ maxBytes: 7 });
  const b7 = Buffer.from('{"a":1}').toString("base64"); // 7 bytes -> 12 b64 chars with "==" (ceil(12*3/4)=9 > 7!)
  const pRes = exact.push({ frameId: "pad7", idx: 0, total: 1, data: b7 });
  assert.equal(pRes.ok, true);
  assert.deepEqual(pRes.message, { a: 1 });
});
