import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_HOST_ALLOWED_ORIGINS,
  DEFAULT_ICE_SERVERS,
  MAX_PENDING_SOCKETS,
  MAX_SIGNAL_BYTES,
  PENDING_ALARM_DELAY_MS,
  PENDING_SOCKET_TTL_MS,
  SIGNAL_RATE_MAX_FRAMES,
  SIGNAL_RATE_WINDOW_MS,
  getHostAllowedOrigins,
  handleRoomAlarm,
  handleRoomClose,
  handleRoomFetch,
  handleRoomMessage,
  handleWorkerFetch,
} from "../src/protocol.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

class MockWebSocket {
  constructor() {
    this.sent = [];
    this.closed = false;
    this.closeCode = null;
    this.closeReason = null;
    this._attachment = null;
    this._onCloseHook = null;
  }

  send(data) {
    if (this.closed) throw new Error("WebSocket closed");
    this.sent.push(typeof data === "string" ? JSON.parse(data) : data);
  }

  close(code = 1000, reason = "") {
    if (this.closed) return;
    this.closed = true;
    this.closeCode = code;
    this.closeReason = reason;
    this._onCloseHook?.(this);
  }

  serializeAttachment(obj) {
    // Round-trip through JSON to mirror Cloudflare DO hibernation serialization.
    this._attachment = JSON.parse(JSON.stringify(obj));
  }

  deserializeAttachment() {
    return this._attachment ? JSON.parse(JSON.stringify(this._attachment)) : null;
  }
}

class MockDurableObjectState {
  constructor({ keepClosedInList = false } = {}) {
    this.sockets = new Map(); // ws -> tags[]
    this.keepClosedInList = keepClosedInList;
    this.alarmAt = null;
    this.alarmCalls = [];
    this.storage = {
      getAlarm: async () => this.alarmAt,
      setAlarm: async (ts) => {
        this.alarmAt = ts;
        this.alarmCalls.push(ts);
      },
    };
  }

  acceptWebSocket(ws, tags = []) {
    this.sockets.set(ws, [...tags]);
    ws._onCloseHook = (closedWs) => {
      if (!this.keepClosedInList) {
        this.sockets.delete(closedWs);
      }
    };
  }

  getWebSockets(tag) {
    const out = [];
    for (const [ws, tags] of this.sockets.entries()) {
      if (!tag || tags.includes(tag)) out.push(ws);
    }
    return out;
  }
}

function createHarness(envOverrides = {}, fetchImpl = null, opts = {}) {
  let currentNow = opts.startTime ?? 1_700_000_000_000;
  const ctx = new MockDurableObjectState({
    keepClosedInList: Boolean(opts.keepClosedInList),
  });
  const env = {
    ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page",
    HOST_ALLOWED_ORIGINS: "https://staging.phx.page",
    MAX_VIEWERS_PER_ROOM: "10",
    ...envOverrides,
  };

  class Pair {
    constructor() {
      this[0] = new MockWebSocket(); // client
      this[1] = new MockWebSocket(); // server
    }
  }

  const deps = {
    WebSocketPair: Pair,
    createUpgradeResponse: (client) => ({ status: 101, webSocket: client }),
    now: () => currentNow,
    ...(fetchImpl ? { fetch: fetchImpl } : {}),
  };

  const roomStub = {
    async fetch(req) {
      return handleRoomFetch(ctx, env, req, deps);
    },
  };

  const routedRooms = [];
  env.SIGNAL_ROOMS = {
    idFromName(name) {
      routedRooms.push(name);
      return `do:${name}`;
    },
    get() {
      return roomStub;
    },
  };

  async function connect({
    roomId,
    role = null,
    origin = "https://staging.phx.page",
    path = "/__signal",
  }) {
    const qs = new URLSearchParams();
    if (roomId !== undefined) qs.set("room", roomId);
    if (role !== null) qs.set("role", role);
    const url = `https://signal-staging.phx.page${path}${qs.toString() ? `?${qs}` : ""}`;
    const headers = new Headers({ Upgrade: "websocket" });
    if (origin !== null) headers.set("Origin", origin);
    const req = new Request(url, { method: "GET", headers });
    const res = await handleWorkerFetch(req, env);
    if (res.status !== 101) return { res, serverWs: null };
    const serverWs = Array.from(ctx.sockets.keys()).at(-1);
    return { res, serverWs };
  }

  async function send(ws, msg) {
    const raw = typeof msg === "string" || msg instanceof ArrayBuffer ? msg : JSON.stringify(msg);
    await handleRoomMessage(ctx, env, ws, raw, deps);
  }

  function disconnect(ws) {
    handleRoomClose(ctx, ws);
    ctx.sockets.delete(ws);
  }

  function advanceTime(ms) {
    currentNow += ms;
  }

  async function runAlarm() {
    ctx.alarmAt = null;
    return handleRoomAlarm(ctx, currentNow);
  }

  return {
    ctx,
    env,
    routedRooms,
    connect,
    send,
    disconnect,
    advanceTime,
    runAlarm,
    getNow: () => currentNow,
  };
}

const VALID_ROOM = "room_staging_123456";

test("worker fetch enforces health, upgrade, path, Origin allowlist, and room validation", async () => {
  const { env, connect } = createHarness();

  const healthRes = await handleWorkerFetch(new Request("https://signal-staging.phx.page/health"), env);
  assert.equal(healthRes.status, 200);
  assert.equal(healthRes.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const noUpgrade = await handleWorkerFetch(
    new Request(`https://signal-staging.phx.page/__signal?room=${VALID_ROOM}`),
    env
  );
  assert.equal(noUpgrade.status, 426);

  const missingOrigin = await connect({ roomId: VALID_ROOM, origin: null });
  assert.equal(missingOrigin.res.status, 403);

  const badOrigin = await connect({ roomId: VALID_ROOM, origin: "https://evil.example" });
  assert.equal(badOrigin.res.status, 403);

  const badPath = await connect({ roomId: VALID_ROOM, path: "/other" });
  assert.equal(badPath.res.status, 404);

  const shortRoom = await connect({ roomId: "short" });
  assert.equal(shortRoom.res.status, 400);

  const badRole = await connect({ roomId: VALID_ROOM, role: "admin" });
  assert.equal(badRole.res.status, 400);

  const okShareOrigin = await connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(okShareOrigin.res.status, 101);
});

test("full signaling flow: host-open, viewer-join, star-topology relay, disconnect, host-close", async () => {
  const h = createHarness();

  // Viewer joining before host opens -> room_not_found
  const early = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(early.res.status, 101);
  await h.send(early.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  assert.equal(early.serverWs.sent.at(-1).code, "room_not_found");
  assert.equal(early.serverWs.closeCode, 1008);

  // Host opens room
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  assert.equal(host.res.status, 101);
  assert.equal(h.routedRooms.at(-1), VALID_ROOM);
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.deepEqual(host.serverWs.sent.at(-1), {
    type: "room-ready",
    roomId: VALID_ROOM,
    iceServers: DEFAULT_ICE_SERVERS,
  });

  // Duplicate host rejected
  const dupHost = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(dupHost.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(dupHost.serverWs.sent.at(-1).code, "room_exists");
  assert.equal(dupHost.serverWs.closeCode, 1008);

  // Two viewers join
  const v1 = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(v1.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  const v1Joined = v1.serverWs.sent.at(-1);
  assert.equal(v1Joined.type, "joined");
  assert.equal(v1Joined.roomId, VALID_ROOM);
  assert.match(v1Joined.peerId, /^p_[A-Za-z0-9_-]+$/);
  assert.deepEqual(v1Joined.iceServers, DEFAULT_ICE_SERVERS);
  assert.deepEqual(host.serverWs.sent.at(-1), {
    type: "peer-joined",
    peerId: v1Joined.peerId,
    iceServers: DEFAULT_ICE_SERVERS,
  });

  const v2 = await h.connect({
    roomId: VALID_ROOM,
    origin: "https://live-staging.phx.page", // works without ?role too!
  });
  await h.send(v2.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  const v2Joined = v2.serverWs.sent.at(-1);
  assert.equal(v2Joined.type, "joined");
  assert.notEqual(v2Joined.peerId, v1Joined.peerId);

  // Host -> viewer1 offer relay
  await h.send(host.serverWs, {
    type: "signal",
    to: v1Joined.peerId,
    payload: { type: "offer", sdp: "v=0-offer" },
  });
  assert.deepEqual(v1.serverWs.sent.at(-1), {
    type: "signal",
    from: "host",
    payload: { type: "offer", sdp: "v=0-offer" },
  });

  // Viewer1 -> host answer relay
  await h.send(v1.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "answer", sdp: "v=0-answer" },
  });
  assert.deepEqual(host.serverWs.sent.at(-1), {
    type: "signal",
    from: v1Joined.peerId,
    payload: { type: "answer", sdp: "v=0-answer" },
  });

  // Viewer1 -> Viewer2 MUST be blocked (forbidden_target)
  const v2Before = v2.serverWs.sent.length;
  await h.send(v1.serverWs, {
    type: "signal",
    to: v2Joined.peerId,
    payload: { type: "candidate", candidate: { candidate: "cand" } },
  });
  assert.equal(v1.serverWs.sent.at(-1).code, "forbidden_target");
  assert.equal(v2.serverWs.sent.length, v2Before);

  // Viewer1 disconnects -> host gets peer-left
  h.disconnect(v1.serverWs);
  assert.deepEqual(host.serverWs.sent.at(-1), { type: "peer-left", peerId: v1Joined.peerId });

  // Host closes room -> remaining viewer gets host-offline and closes
  await h.send(host.serverWs, { type: "host-close" });
  assert.deepEqual(v2.serverWs.sent.at(-1), { type: "host-offline" });
  assert.equal(v2.serverWs.closeCode, 1000);
  assert.equal(host.serverWs.closeCode, 1000);
});

test("enforces MAX_VIEWERS_PER_ROOM = 10, 64 KiB payload cap (1009), and binary frame rejection", async () => {
  const h = createHarness();
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });

  const viewers = [];
  for (let i = 0; i < 10; i++) {
    const v = await h.connect({
      roomId: VALID_ROOM,
      role: "viewer",
      origin: "https://live-staging.phx.page",
    });
    await h.send(v.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
    assert.equal(v.serverWs.sent.at(-1).type, "joined");
    viewers.push(v);
  }

  // 11th viewer rejected with room_full
  const v11 = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(v11.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  assert.equal(v11.serverWs.sent.at(-1).code, "room_full");
  assert.equal(v11.serverWs.closeCode, 1008);

  // Oversized message (> 64 KiB) closes with 1009
  const huge = JSON.stringify({ type: "signal", to: "host", payload: { type: "offer", sdp: "x".repeat(MAX_SIGNAL_BYTES + 100) } });
  await h.send(viewers[0].serverWs, huge);
  assert.equal(viewers[0].serverWs.closeCode, 1009);

  // Binary message closes with 1003
  await h.send(viewers[1].serverWs, new ArrayBuffer(16));
  assert.equal(viewers[1].serverWs.closeCode, 1003);

  // Sudden host disconnect notifies all remaining viewers
  h.disconnect(host.serverWs);
  assert.deepEqual(viewers[2].serverWs.sent.at(-1), { type: "host-offline" });
  assert.equal(viewers[2].serverWs.closeCode, 1000);
});

test("fetches Cloudflare Calls TURN credentials when secrets are configured", async () => {
  const calls = [];
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: ["turn:turn.cloudflare.com:3478?transport=udp"],
          username: "u-test",
          credential: "c-test",
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const h = createHarness(
    { TURN_TOKEN_ID: "tok_123", TURN_API_TOKEN: "secret_abc" },
    mockFetch
  );

  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });

  assert.equal(calls.length, 1);
  assert.equal(
    calls[0].url,
    "https://rtc.live.cloudflare.com/v1/turn/keys/tok_123/credentials/generate-ice-servers"
  );
  assert.equal(calls[0].init.headers.Authorization, "Bearer secret_abc");
  assert.deepEqual(JSON.parse(calls[0].init.body), { ttl: 3600 });

  const ready = host.serverWs.sent.at(-1);
  assert.equal(ready.type, "room-ready");
  assert.equal(ready.iceServers.length, 2);
  assert.deepEqual(ready.iceServers[0], DEFAULT_ICE_SERVERS[0]);
  assert.equal(ready.iceServers[1].username, "u-test");
});

test("pending-socket cap (4), stale (>5s) eviction before 429, and alarm() cleanup", async () => {
  const h = createHarness();
  const t0 = h.getNow();

  // Open 4 unregistered pending sockets -> all accepted and alarm scheduled at t0 + 10s
  const pending = [];
  for (let i = 0; i < MAX_PENDING_SOCKETS; i++) {
    const conn = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
    assert.equal(conn.res.status, 101);
    pending.push(conn.serverWs);
  }
  assert.equal(h.ctx.alarmAt, t0 + PENDING_ALARM_DELAY_MS);

  // 5th fresh pending socket immediately rejected with 429 (cannot exceed 4 unregistered sockets)
  const rejected = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
  assert.equal(rejected.res.status, 429);

  // Advance clock past 5s TTL -> next connection evicts stale pending sockets BEFORE returning 429
  h.advanceTime(PENDING_SOCKET_TTL_MS + 1);
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  assert.equal(host.res.status, 101);
  for (const ws of pending) {
    assert.equal(ws.closed, true);
    assert.equal(ws.closeCode, 1008);
  }

  // Register host so it is NOT evicted by alarm()
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(host.serverWs.sent.at(-1).type, "room-ready");

  // Open one idle pending viewer, then advance 3s and open a second idle pending viewer
  const staleIdle = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
  assert.equal(staleIdle.res.status, 101);
  h.advanceTime(3_000);
  const freshIdle = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
  assert.equal(freshIdle.res.status, 101);

  // Advance 2.5s (staleIdle age = 5.5s > 5s; freshIdle age = 2.5s <= 5s) and trigger alarm()
  h.advanceTime(2_500);
  const evictedCount = await h.runAlarm();
  assert.equal(evictedCount, 1);
  assert.equal(staleIdle.serverWs.closed, true);
  assert.equal(staleIdle.serverWs.closeCode, 1008);
  assert.equal(freshIdle.serverWs.closed, false);
  assert.equal(host.serverWs.closed, false);
  // Alarm was rescheduled to reap freshIdle once it passes TTL
  assert.ok(h.ctx.alarmAt > h.getNow());

  // Advance another 3s and trigger alarm() -> freshIdle reaped, host stays open
  h.advanceTime(3_000);
  const evictedCount2 = await h.runAlarm();
  assert.equal(evictedCount2, 1);
  assert.equal(freshIdle.serverWs.closed, true);
  assert.equal(host.serverWs.closed, false);
});

test("closed sockets still in getWebSockets() are NOT counted, and handleRoomClose reciprocates close()", async () => {
  const h = createHarness({}, null, { keepClosedInList: true });

  // Open 4 sockets and mark them closed via handleRoomClose while keeping them in ctx.sockets
  for (let i = 0; i < MAX_PENDING_SOCKETS + 2; i++) {
    const conn = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
    assert.equal(conn.res.status, 101);
    handleRoomClose(h.ctx, conn.serverWs);
    assert.equal(conn.serverWs.closed, true);
    assert.equal(conn.serverWs.closeCode, 1000);
  }

  // Even though ctx.getWebSockets() holds 6 closed sockets, a new host connects with 101 (not 429)
  assert.equal(h.ctx.getWebSockets().length, MAX_PENDING_SOCKETS + 2);
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  assert.equal(host.res.status, 101);
});

test("enforces per-socket signal rate cap (60 frames / 10s window, closes 1008 on flood)", async () => {
  const h = createHarness();
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });

  const viewer = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(viewer.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  const peerId = viewer.serverWs.sent.at(-1).peerId;

  // Host admits viewer with offer before viewer sends ICE candidates
  await h.send(host.serverWs, {
    type: "signal",
    to: peerId,
    payload: { type: "offer", sdp: "v=0-offer" },
  });

  // Send 60 signal frames within 10s window -> all succeed
  for (let i = 0; i < SIGNAL_RATE_MAX_FRAMES; i++) {
    await h.send(viewer.serverWs, {
      type: "signal",
      to: "host",
      payload: { type: "candidate", candidate: { candidate: `candidate:${i} 1 udp 1 127.0.0.1 1234 typ host`, sdpMid: "0", sdpMLineIndex: 0 } },
    });
  }
  assert.equal(viewer.serverWs.closed, false);

  // Advance past 10s window -> counter resets and another 60 succeed
  h.advanceTime(SIGNAL_RATE_WINDOW_MS);
  for (let i = 0; i < SIGNAL_RATE_MAX_FRAMES; i++) {
    await h.send(viewer.serverWs, {
      type: "signal",
      to: "host",
      payload: { type: "candidate", candidate: { candidate: `candidate:${100 + i} 1 udp 1 127.0.0.1 1234 typ host`, sdpMid: "0", sdpMLineIndex: 0 } },
    });
  }
  assert.equal(viewer.serverWs.closed, false);

  // 61st frame in same window -> rate_limited error, closes with 1008, notifies host peer-left
  await h.send(viewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "candidate", candidate: { candidate: "candidate:999 1 udp 1 127.0.0.1 1234 typ host", sdpMid: "0", sdpMLineIndex: 0 } },
  });
  assert.equal(viewer.serverWs.sent.at(-1).code, "rate_limited");
  assert.equal(viewer.serverWs.closeCode, 1008);
  assert.deepEqual(host.serverWs.sent.at(-1), { type: "peer-left", peerId });
});

test("enforces HOST_ALLOWED_ORIGINS on ?role=host and host-open without allocating rooms or minting TURN credentials", async () => {
  const turnCalls = [];
  const mockFetch = async (url, init) => {
    turnCalls.push({ url, init });
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: ["turn:turn.cloudflare.com:3478?transport=udp"],
          username: "u-host",
          credential: "c-host",
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const h = createHarness(
    {
      ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page",
      HOST_ALLOWED_ORIGINS: "https://staging.phx.page,http://127.0.0.1:8080,http://localhost:8080",
      TURN_TOKEN_ID: "tok_guard",
      TURN_API_TOKEN: "secret_guard",
    },
    mockFetch
  );

  // 1. Viewer-only origin requesting ?role=host is rejected immediately with 403 at upgrade
  const badRoleUpgrade = await h.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(badRoleUpgrade.res.status, 403);
  assert.equal(turnCalls.length, 0);

  // 2. Viewer-only origin connecting WITHOUT ?role gets 101, stores validated origin in attachment,
  //    and attempting host-open is rejected with forbidden_origin + close 1008 without TURN calls
  const viewerAsHost = await h.connect({
    roomId: VALID_ROOM,
    role: null,
    origin: "https://live-staging.phx.page",
  });
  assert.equal(viewerAsHost.res.status, 101);
  assert.equal(viewerAsHost.serverWs.deserializeAttachment().origin, "https://live-staging.phx.page");

  await h.send(viewerAsHost.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(viewerAsHost.serverWs.sent.at(-1).type, "error");
  assert.equal(viewerAsHost.serverWs.sent.at(-1).code, "forbidden_origin");
  assert.equal(viewerAsHost.serverWs.closeCode, 1008);
  assert.equal(turnCalls.length, 0, "Rejected viewer-origin host-open must never mint TURN credentials");

  // 3. Legitimate host origin (https://staging.phx.page) can open the exact same room and mint TURN
  const realHost = await h.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: "https://staging.phx.page",
  });
  assert.equal(realHost.res.status, 101);
  assert.equal(realHost.serverWs.deserializeAttachment().origin, "https://staging.phx.page");
  await h.send(realHost.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(realHost.serverWs.sent.at(-1).type, "room-ready");
  assert.equal(turnCalls.length, 1);

  // 4. Viewer-only origin can still legitimately viewer-join that room
  const realViewer = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(realViewer.res.status, 101);
  await h.send(realViewer.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  assert.equal(realViewer.serverWs.sent.at(-1).type, "joined");
});

test("HOST_ALLOWED_ORIGINS fails closed when blank or omitted with custom ALLOWED_ORIGINS, and wrangler.jsonc excludes localhost", async () => {
  // 1. wrangler.jsonc staging config allows only https://staging.phx.page for hosting (no loopback origins)
  const wranglerRaw = fs.readFileSync(path.join(__dirname, "..", "wrangler.jsonc"), "utf8");
  assert.ok(
    wranglerRaw.includes('"HOST_ALLOWED_ORIGINS": "https://staging.phx.page"'),
    "Staging wrangler.jsonc must restrict HOST_ALLOWED_ORIGINS strictly to https://staging.phx.page"
  );
  assert.equal(wranglerRaw.includes("127.0.0.1"), false, "Staging wrangler.jsonc must not allow 127.0.0.1");
  assert.equal(wranglerRaw.includes("localhost"), false, "Staging wrangler.jsonc must not allow localhost");

  // 2. Unit checks on getHostAllowedOrigins
  assert.deepEqual([...getHostAllowedOrigins({})], DEFAULT_HOST_ALLOWED_ORIGINS);
  assert.deepEqual([...getHostAllowedOrigins(undefined)], DEFAULT_HOST_ALLOWED_ORIGINS);
  assert.equal(getHostAllowedOrigins({ HOST_ALLOWED_ORIGINS: "" }).size, 0);
  assert.equal(getHostAllowedOrigins({ HOST_ALLOWED_ORIGINS: "  ,  " }).size, 0);
  assert.equal(
    getHostAllowedOrigins({ ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page" }).size,
    0,
    "Custom ALLOWED_ORIGINS without HOST_ALLOWED_ORIGINS must fail closed"
  );

  // 3. Missing HOST_ALLOWED_ORIGINS with custom ALLOWED_ORIGINS fails closed on ?role=host and host-open
  for (const envCase of [
    { ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page", HOST_ALLOWED_ORIGINS: undefined },
    { ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page", HOST_ALLOWED_ORIGINS: "" },
    { ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page", HOST_ALLOWED_ORIGINS: "   " },
  ]) {
    const h = createHarness(envCase);
    const roleHost = await h.connect({
      roomId: VALID_ROOM,
      role: "host",
      origin: "https://staging.phx.page",
    });
    assert.equal(roleHost.res.status, 403, "?role=host must fail closed with 403");

    const noRole = await h.connect({
      roomId: VALID_ROOM,
      role: null,
      origin: "https://staging.phx.page",
    });
    assert.equal(noRole.res.status, 101);
    await h.send(noRole.serverWs, { type: "host-open", roomId: VALID_ROOM });
    assert.equal(noRole.serverWs.sent.at(-1).code, "forbidden_origin");
    assert.equal(noRole.serverWs.closeCode, 1008);
  }

  // 4. Default staging runtime (neither ALLOWED_ORIGINS nor HOST_ALLOWED_ORIGINS set) defaults to staging host only
  const defaultH = createHarness({ ALLOWED_ORIGINS: undefined, HOST_ALLOWED_ORIGINS: undefined });
  const liveHost = await defaultH.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(liveHost.res.status, 403);
  const stagingHost = await defaultH.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: "https://staging.phx.page",
  });
  assert.equal(stagingHost.res.status, 101);
  await defaultH.send(stagingHost.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(stagingHost.serverWs.sent.at(-1).type, "room-ready");
});

test("protocol-violation closes on registered viewers/host notify peers (peer-left / host-offline) without duplicating on handleRoomClose", async () => {
  const h = createHarness();
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });

  const joinViewer = async () => {
    const v = await h.connect({
      roomId: VALID_ROOM,
      role: "viewer",
      origin: "https://live-staging.phx.page",
    });
    await h.send(v.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
    const joined = v.serverWs.sent.at(-1);
    assert.equal(joined.type, "joined");
    return { ws: v.serverWs, peerId: joined.peerId };
  };

  // 1. Registered viewer sends binary frame -> closes 1003 and delivers peer-left to host
  const vBin = await joinViewer();
  await h.send(vBin.ws, new ArrayBuffer(8));
  assert.equal(vBin.ws.closeCode, 1003);
  assert.deepEqual(host.serverWs.sent.at(-1), { type: "peer-left", peerId: vBin.peerId });

  // Subsequent handleRoomClose must NOT duplicate peer-left
  const hostMsgsAfterBin = host.serverWs.sent.length;
  h.disconnect(vBin.ws);
  assert.equal(host.serverWs.sent.length, hostMsgsAfterBin);

  // 2. Registered viewer sends invalid JSON -> closes 1003 and delivers peer-left to host
  const vBadJson = await joinViewer();
  await h.send(vBadJson.ws, "{not-json");
  assert.equal(vBadJson.ws.closeCode, 1003);
  assert.deepEqual(host.serverWs.sent.at(-1), { type: "peer-left", peerId: vBadJson.peerId });

  // 3. Registered viewer sends oversized payload -> closes 1009 and delivers peer-left to host
  const vHuge = await joinViewer();
  await h.send(
    vHuge.ws,
    JSON.stringify({ type: "signal", to: "host", payload: { type: "offer", sdp: "x".repeat(MAX_SIGNAL_BYTES + 16) } })
  );
  assert.equal(vHuge.ws.closeCode, 1009);
  assert.deepEqual(host.serverWs.sent.at(-1), { type: "peer-left", peerId: vHuge.peerId });

  // 4. Registered host sends binary frame -> closes 1003 and notifies remaining viewer with host-offline
  const vStay = await joinViewer();
  await h.send(host.serverWs, new ArrayBuffer(8));
  assert.equal(host.serverWs.closeCode, 1003);
  assert.deepEqual(vStay.ws.sent.at(-1), { type: "host-offline" });
  assert.equal(vStay.ws.closeCode, 1000);
});

test("host-only approval-pending and approval-denied signals relay cleanly and reject viewer spoofing", async () => {
  const h = createHarness();
  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM });
  assert.equal(host.serverWs.sent.at(-1).type, "room-ready");

  const viewer = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(viewer.serverWs, { type: "viewer-join", roomId: VALID_ROOM });
  const joined = viewer.serverWs.sent.at(-1);
  assert.equal(joined.type, "joined");
  const viewerId = joined.peerId;

  // 1. Viewer attempting to spoof approval-pending or approval-denied is rejected and NEVER relayed
  const hostCountBeforeSpoof = host.serverWs.sent.length;
  await h.send(viewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "approval-pending" },
  });
  assert.equal(viewer.serverWs.sent.at(-1).type, "error");
  assert.equal(viewer.serverWs.sent.at(-1).code, "invalid_signal_payload");
  assert.equal(host.serverWs.sent.length, hostCountBeforeSpoof);

  await h.send(viewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "approval-denied" },
  });
  assert.equal(viewer.serverWs.sent.at(-1).type, "error");
  assert.equal(viewer.serverWs.sent.at(-1).code, "invalid_signal_payload");
  assert.equal(host.serverWs.sent.length, hostCountBeforeSpoof);

  // 2. Host sending approval-pending strips extra fields and leaves viewer socket open
  await h.send(host.serverWs, {
    type: "signal",
    to: viewerId,
    payload: { type: "approval-pending", extra: "ignored" },
  });
  assert.deepEqual(viewer.serverWs.sent.at(-1), {
    type: "signal",
    from: "host",
    payload: { type: "approval-pending" },
  });
  assert.equal(viewer.serverWs.closed, false);

  // 3. Host sending approval-denied strips extra fields, delivers signal, closes viewer socket,
  //    and does NOT emit a redundant peer-left back to the host
  const hostCountBeforeDeny = host.serverWs.sent.length;
  await h.send(host.serverWs, {
    type: "signal",
    to: viewerId,
    payload: { type: "approval-denied", reason: "ignored" },
  });
  assert.deepEqual(viewer.serverWs.sent.at(-1), {
    type: "signal",
    from: "host",
    payload: { type: "approval-denied" },
  });
  assert.equal(viewer.serverWs.closed, true);
  assert.equal(viewer.serverWs.closeCode, 1000);
  assert.equal(host.serverWs.sent.length, hostCountBeforeDeny, "Host-initiated approval-denied must not echo redundant peer-left");
});

test("zero-knowledge knockHash proof, cached room TURN, pre-admission signal gate, schema stripping, and reserved host slot", async () => {
  const turnCalls = [];
  const mockFetch = async (url, init) => {
    turnCalls.push({ url, init });
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: ["turn:turn.cloudflare.com:3478?transport=udp"],
          username: "u-cached",
          credential: "c-cached",
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const h = createHarness({ TURN_TOKEN_ID: "tok_cache", TURN_API_TOKEN: "sec_cache" }, mockFetch);

  // 1. Even when 4 fresh viewer pending sockets fill MAX_PENDING_SOCKETS, ?role=host still gets reserved headroom
  for (let i = 0; i < MAX_PENDING_SOCKETS; i++) {
    const idleV = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
    assert.equal(idleV.res.status, 101);
  }
  const extraViewer = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
  assert.equal(extraViewer.res.status, 429);

  const host = await h.connect({ roomId: VALID_ROOM, role: "host" });
  assert.equal(host.res.status, 101, "Host origin ?role=host must not be locked out by viewer pending churn");

  // Compute knockToken, knockHash = SHA-256(knockToken), and host-only reconnect hostToken
  const knockToken = "a".repeat(64);
  const hostToken = "f".repeat(64);
  const digestBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(knockToken));
  const knockHash = Array.from(new Uint8Array(digestBuf), (b) => b.toString(16).padStart(2, "0")).join("");

  await h.send(host.serverWs, { type: "host-open", roomId: VALID_ROOM, knockHash, hostToken });
  assert.equal(host.serverWs.sent.at(-1).type, "room-ready");
  assert.equal(turnCalls.length, 1);

  // Advance clock past 5s so idle pending viewer sockets can be evicted on next connect
  h.advanceTime(PENDING_SOCKET_TTL_MS + 10);

  // 2. Repeated invalid knockTokens (30 > ROOM_JOIN_RATE_MAX=25) are rejected BEFORE charging room join quota,
  //    BEFORE allocating slots, BEFORE TURN fetches, and BEFORE notifying host
  const hostMsgsBefore = host.serverWs.sent.length;
  for (let i = 0; i < 30; i++) {
    const badViewer = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
    assert.equal(badViewer.res.status, 101);
    await h.send(badViewer.serverWs, { type: "viewer-join", roomId: VALID_ROOM, knockToken: "b".repeat(64) });
    assert.equal(badViewer.serverWs.sent.at(-1).code, "unauthorized");
    assert.equal(badViewer.serverWs.closeCode, 1008);
  }
  assert.equal(host.serverWs.sent.length, hostMsgsBefore, "Unverified viewers must never trigger peer-joined");
  assert.equal(turnCalls.length, 1, "Unverified viewers must never trigger TURN fetch");

  // 3. Viewer with valid knockToken STILL succeeds after 30 invalid knocks, AND receives STUN-only
  //    on `joined` (ZERO TURN credentials leaked before host approval!)
  const goodViewer = await h.connect({ roomId: VALID_ROOM, role: "viewer", origin: "https://live-staging.phx.page" });
  assert.equal(goodViewer.res.status, 101);
  await h.send(goodViewer.serverWs, { type: "viewer-join", roomId: VALID_ROOM, knockToken });
  const joined = goodViewer.serverWs.sent.at(-1);
  assert.equal(joined.type, "joined");
  assert.deepEqual(joined.iceServers, DEFAULT_ICE_SERVERS, "Pre-approval joined must NOT leak TURN credentials");
  assert.equal(turnCalls.length, 1, "Cached room TURN credentials must be reused");
  const peerId = joined.peerId;

  // 4. Unadmitted viewer cannot relay signals to host before host sends offer
  const hostMsgsPreAdmit = host.serverWs.sent.length;
  await h.send(goodViewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "answer", sdp: "v=0-early" },
  });
  assert.equal(goodViewer.serverWs.sent.at(-1).code, "awaiting_approval");
  assert.equal(host.serverWs.sent.length, hostMsgsPreAdmit);

  // Viewer cannot send offer payloads at all
  await h.send(goodViewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "offer", sdp: "v=0-spoof" },
  });
  assert.equal(goodViewer.serverWs.sent.at(-1).code, "invalid_signal_payload");

  // 5. Host sends offer with extra arbitrary keys -> keys stripped, viewer admitted,
  //    and cached TURN iceServers delivered ONLY on admission (still 1 TURN call total!)
  await h.send(host.serverWs, {
    type: "signal",
    to: peerId,
    payload: { type: "offer", sdp: "v=0-real-offer", injected: "evil" },
  });
  const offerMsg = goodViewer.serverWs.sent.at(-1);
  assert.deepEqual(offerMsg.payload, { type: "offer", sdp: "v=0-real-offer" });
  assert.equal(offerMsg.from, "host");
  assert.equal(offerMsg.iceServers.length, 2, "Admitted viewer receives cached TURN credentials on offer");
  assert.equal(offerMsg.iceServers[1].username, "u-cached");
  assert.equal(turnCalls.length, 1);

  // Now admitted viewer answer relays cleanly with extra fields stripped
  await h.send(goodViewer.serverWs, {
    type: "signal",
    to: "host",
    payload: { type: "answer", sdp: "v=0-real-answer", junk: 123 },
  });
  assert.deepEqual(host.serverWs.sent.at(-1), {
    type: "signal",
    from: peerId,
    payload: { type: "answer", sdp: "v=0-real-answer" },
  });

  // 6. After host disconnects, another caller without matching hostToken CANNOT squat the roomId,
  //    while the legitimate host carrying hostToken can reclaim cleanly
  h.disconnect(host.serverWs);
  const squatter = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(squatter.serverWs, { type: "host-open", roomId: VALID_ROOM, knockHash });
  assert.equal(squatter.serverWs.sent.at(-1).code, "unauthorized");
  assert.equal(squatter.serverWs.closeCode, 1008);

  const realReconnect = await h.connect({ roomId: VALID_ROOM, role: "host" });
  await h.send(realReconnect.serverWs, { type: "host-open", roomId: VALID_ROOM, knockHash, hostToken });
  assert.equal(realReconnect.serverWs.sent.at(-1).type, "room-ready");
});
