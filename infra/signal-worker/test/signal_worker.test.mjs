import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ABUSE_SUSPENDED_CLOSE_CODE,
  ABUSE_SUSPENDED_MESSAGE,
  ADMIN_REVOKE_MAX_BODY_BYTES,
  CLUSTER_AUTH_TIMEOUT_MS,
  CONTROL_PLANE_RATE_MAX_FRAMES,
  DEFAULT_HOST_ALLOWED_ORIGINS,
  DEFAULT_ICE_SERVERS,
  ENROLL_DEFAULT_TTL_MS,
  ENROLL_MAX_TTL_MS,
  ENROLL_MIN_TTL_MS,
  MAX_CLUSTER_NODES,
  MAX_MLDSA_VERIFIES_PER_WINDOW,
  MAX_PENDING_SOCKETS,
  MAX_SIGNAL_BYTES,
  MAX_VIEWERS_PER_CLUSTER,
  MAX_VIEWERS_PER_NODE,
  MLDSA_RATE_WINDOW_MS,
  PENDING_ALARM_DELAY_MS,
  PENDING_SOCKET_TTL_MS,
  SIGNAL_RATE_MAX_FRAMES,
  SIGNAL_RATE_WINDOW_MS,
  canServeWebRole,
  getHostAllowedOrigins,
  handleRoomAlarm,
  handleRoomClose,
  handleRoomFetch,
  handleRoomMessage,
  handleWorkerFetch,
  isAbuseBlocked,
  isAllowedClusterViewerSubdomainOrigin,
  parseClusterSubdomainBaseHost,
} from "../src/protocol.js";
import {
  getEffectiveNodeVariant,
  selectRouteTarget,
  verifyChallenge,
  verifyDbCharter,
  verifyEnrollOpenProof,
  verifyNodeCertificate,
  verifyRoutingPolicy,
  verifyViewerKeyPolicy,
} from "../src/cluster_verify.js";
import {
  DB_CHARTER_PAYLOAD_KEYS,
  DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR,
  DEFAULT_PG_MAJOR,
  DOM_DB_CHARTER,
  SUPPORTED_PG_MAJORS,
  getCharterPgMajor,
} from "../../../public/__phx/cluster/core/db_charter.js";
import { ml_dsa87 } from "../../../public/vendor/pqc_core.min.mjs";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  concatBytes,
  generateClusterRoot,
  generateEnrollmentSecret,
  generateNodeIdentity,
  jcsStringify,
  sha512Hex,
  signChallenge,
  signEnrollOpenProof,
  signNodeCertificate,
  signRevocationList,
  signRoutingPolicy,
  signViewerKeyPolicy,
  signDbCharter,
} from "../../../public/cluster_crypto.js";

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
  constructor({ keepClosedInList = false, backingStore = null } = {}) {
    this.sockets = new Map(); // ws -> tags[]
    this.keepClosedInList = keepClosedInList;
    this.alarmAt = null;
    this.alarmCalls = [];
    this._store = backingStore || new Map();
    this.storage = {
      get: async (key) => (this._store.has(key) ? JSON.parse(JSON.stringify(this._store.get(key))) : undefined),
      put: async (key, val) => {
        this._store.set(key, JSON.parse(JSON.stringify(val)));
      },
      delete: async (key) => {
        this._store.delete(key);
      },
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
    backingStore: opts.backingStore || null,
  });
  const env = {
    ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page",
    HOST_ALLOWED_ORIGINS: "https://staging.phx.page",
    MAX_VIEWERS_PER_ROOM: "10",
    ...envOverrides,
  };

  let lastServerWs = null;
  class Pair {
    constructor() {
      this[0] = new MockWebSocket(); // client
      this[1] = new MockWebSocket(); // server
      lastServerWs = this[1];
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
    clusterId,
    enrollId,
    enrollClusterId,
    role = null,
    origin = "https://staging.phx.page",
    path = "/__signal",
  }) {
    const qs = new URLSearchParams();
    if (roomId !== undefined) qs.set("room", roomId);
    if (clusterId !== undefined) qs.set("cluster", clusterId);
    if (enrollId !== undefined) qs.set("enroll", enrollId);
    if (enrollClusterId !== undefined) qs.set("clusterId", enrollClusterId);
    if (role !== null) qs.set("role", role);
    const url = `https://signal-staging.phx.page${path}${qs.toString() ? `?${qs}` : ""}`;
    const headers = new Headers({ Upgrade: "websocket" });
    if (origin !== null) headers.set("Origin", origin);
    lastServerWs = null;
    const req = new Request(url, { method: "GET", headers });
    const res = await handleWorkerFetch(req, env);
    if (res.status !== 101) return { res, serverWs: null };
    const serverWs = lastServerWs || Array.from(ctx.sockets.keys()).at(-1);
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
  // 1. wrangler.jsonc staging config allows staging.phx.page and sandbox-staging.phx.page for hosting (no loopback origins)
  const wranglerRaw = fs.readFileSync(path.join(__dirname, "..", "wrangler.jsonc"), "utf8");
  assert.ok(
    wranglerRaw.includes('"HOST_ALLOWED_ORIGINS": "https://staging.phx.page,https://sandbox-staging.phx.page"'),
    "Staging wrangler.jsonc must restrict HOST_ALLOWED_ORIGINS strictly to staging.phx.page and sandbox-staging.phx.page"
  );
  assert.ok(
    wranglerRaw.includes("https://sandbox-staging.phx.page"),
    "Staging wrangler.jsonc must allow sandbox-staging.phx.page"
  );
  const prodWranglerRaw = fs.readFileSync(path.join(__dirname, "..", "wrangler.prod.jsonc"), "utf8");
  assert.ok(
    prodWranglerRaw.includes('"HOST_ALLOWED_ORIGINS": "https://phx.page,https://sandbox.phx.page"'),
    "Prod wrangler.prod.jsonc must restrict HOST_ALLOWED_ORIGINS to phx.page and sandbox.phx.page"
  );
  assert.ok(
    prodWranglerRaw.includes("https://sandbox.phx.page"),
    "Prod wrangler.prod.jsonc must allow sandbox.phx.page"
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

// ============================================================================
// PQC Cluster Signaling & Single-Use Enrollment Relay Tests
// ============================================================================

function computeClusterKnockPair(clusterId, viewerKey) {
  const knockToken = sha512Hex(`phx-cluster-knock-token-v1:${clusterId}:${viewerKey}`);
  const viewerKnockHash = sha512Hex(`phx-cluster-knock-hash-v1:${knockToken}`);
  return { knockToken, viewerKnockHash };
}

function computeEnrollKnockPair(enrollSecret) {
  const enrollKnockToken = sha512Hex(`phx-enroll-knock-token-v1:${enrollSecret}`);
  const enrollKnockHash = sha512Hex(`phx-enroll-knock-hash-v1:${enrollKnockToken}`);
  return { enrollKnockToken, enrollKnockHash };
}

function makeTestClusterFixture(now = 1_780_000_000_000) {
  const root = generateClusterRoot(now);
  const rootPub = base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = base64UrlToBytes(root.rootSecretKeyB64);
  const otherRoot = generateClusterRoot(now);
  const otherRootPub = base64UrlToBytes(otherRoot.rootPubKeyB64);
  const otherRootSec = base64UrlToBytes(otherRoot.rootSecretKeyB64);

  function createNode({ label, role, variant, revocationEpoch = 0, ttlMs = 3_600_000, issuedAt = now }) {
    const id = generateNodeIdentity(issuedAt);
    const pub = base64UrlToBytes(id.nodePubKeyB64);
    const sec = base64UrlToBytes(id.nodeSecretKeyB64);
    const cert = signNodeCertificate(rootSec, rootPub, {
      nodePubKeyBytes: pub,
      label,
      role,
      variant,
      issuedAt,
      notBefore: issuedAt,
      expiresAt: issuedAt + ttlMs,
      revocationEpoch,
    });
    return { ...id, pub, sec, cert };
  }

  return {
    root,
    rootPub,
    rootSec,
    otherRoot,
    otherRootPub,
    otherRootSec,
    createNode,
  };
}

function signTestViewerKeyPolicy(rootSec, rootPub, { clusterId, keyEpoch, viewerKnockHash, updatedAt }) {
  const payload = {
    v: 1,
    clusterId,
    rootPubKeyB64: bytesToBase64Url(rootPub),
    keyEpoch,
    viewerKnockHash,
    updatedAt,
  };
  const dom = new TextEncoder().encode("phx-viewer-key-v1\0");
  const msg = concatBytes(dom, new TextEncoder().encode(jcsStringify(payload)));
  const sig = ml_dsa87.sign(msg, rootSec);
  return { payload, sigB64: bytesToBase64Url(sig) };
}

async function authClusterNode(
  h,
  clusterId,
  node,
  {
    serveWeb = false,
    readyForWeb,
    ephemeral,
    viewerKnockHash,
    viewerKeyPolicy,
    viewerKeyEpoch,
    routingPolicy,
    revocationList,
    haProtoVersion,
    origin = "https://staging.phx.page",
  } = {}
) {
  const conn = await h.connect({ clusterId, role: "node", origin });
  assert.equal(conn.res.status, 101);
  const challenge = conn.serverWs.sent.at(-1);
  assert.equal(challenge.type, "cluster-challenge");
  assert.equal(challenge.clusterId, clusterId);
  assert.match(challenge.nonce, /^[0-9a-f]{64}$/);

  const ts = h.getNow();
  const challengeSigB64 = signChallenge(node.sec, {
    purpose: "signal-node-auth",
    clusterId,
    nodeId: node.nodeId,
    nonce: challenge.nonce,
    ts,
  });

  await h.send(conn.serverWs, {
    type: "cluster-node-auth",
    cert: node.cert,
    challengeSigB64,
    ts,
    serveWeb,
    ...(readyForWeb !== undefined ? { readyForWeb } : {}),
    ...(ephemeral !== undefined ? { ephemeral } : {}),
    ...(viewerKnockHash !== undefined ? { viewerKnockHash } : {}),
    ...(viewerKeyPolicy !== undefined ? { viewerKeyPolicy } : {}),
    ...(viewerKeyEpoch !== undefined ? { viewerKeyEpoch } : {}),
    ...(routingPolicy !== undefined ? { routingPolicy } : {}),
    ...(revocationList !== undefined ? { revocationList } : {}),
    ...(haProtoVersion !== undefined ? { haProtoVersion } : {}),
  });
  return { ...conn, challenge };
}

test("cluster challenge-response enforces ML-DSA-87 cert, challenge sig, expiry, clusterId, revocations, and Origin", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const h = createHarness({}, null, { startTime: T0 });
  const clusterId = fx.root.clusterId;

  // 1. Origin and query parameter validation
  const viewerOriginNode = await h.connect({
    clusterId,
    role: "node",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(viewerOriginNode.res.status, 403);

  const evilOriginViewer = await h.connect({
    clusterId,
    role: "viewer",
    origin: "https://evil.example",
  });
  assert.equal(evilOriginViewer.res.status, 403);

  const badClusterId = await h.connect({ clusterId: "NOT_VALID", role: "node" });
  assert.equal(badClusterId.res.status, 400);

  const badClusterRole = await h.connect({ clusterId, role: "host" });
  assert.equal(badClusterRole.res.status, 400);

  const missingClusterRole = await h.connect({ clusterId, role: null });
  assert.equal(missingClusterRole.res.status, 400);

  // 2. Valid control node authenticates and sets viewerKnockHash
  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary" });
  const { viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const ctrlConn = await authClusterNode(h, clusterId, control, { serveWeb: false, viewerKnockHash });
  assert.equal(h.routedRooms.at(-1), `cluster:${clusterId}`);

  const ready = ctrlConn.serverWs.sent.find((m) => m.type === "cluster-node-ready");
  assert.ok(ready, "Expected cluster-node-ready frame");
  assert.equal(ready.clusterId, clusterId);
  assert.equal(ready.nodeId, control.nodeId);
  assert.deepEqual(ready.iceServers, DEFAULT_ICE_SERVERS);
  assert.equal(ready.revocationEpoch, 0);
  assert.equal(ready.nodes.length, 1);

  const topo = ctrlConn.serverWs.sent.at(-1);
  assert.equal(topo.type, "cluster-topology");
  assert.equal(topo.nodes[0].nodeId, control.nodeId);

  // 3. Wrong challenge signature -> auth_failed + 1008
  const web1 = fx.createNode({ label: "web-blue-1", role: "web", variant: "blue" });
  const badSigConn = await h.connect({ clusterId, role: "node" });
  const badSigChal = badSigConn.serverWs.sent.at(-1);
  const wrongNode = fx.createNode({ label: "other", role: "web", variant: "green" });
  const forgedChallengeSig = signChallenge(wrongNode.sec, {
    purpose: "signal-node-auth",
    clusterId,
    nodeId: web1.nodeId,
    nonce: badSigChal.nonce,
    ts: h.getNow(),
  });
  await h.send(badSigConn.serverWs, {
    type: "cluster-node-auth",
    cert: web1.cert,
    challengeSigB64: forgedChallengeSig,
    ts: h.getNow(),
    serveWeb: true,
  });
  assert.equal(badSigConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(badSigConn.serverWs.closeCode, 1008);

  // 4. Expired certificate -> auth_failed + 1008
  const expiredNode = fx.createNode({
    label: "expired-web",
    role: "web",
    variant: "blue",
    issuedAt: T0 - 10_000,
    ttlMs: 5_000,
  });
  const expiredConn = await authClusterNode(h, clusterId, expiredNode, { serveWeb: true });
  assert.equal(expiredConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(expiredConn.serverWs.closeCode, 1008);

  // 5. Wrong clusterId cert (signed by another cluster root) -> auth_failed + 1008
  const foreignId = generateNodeIdentity(T0);
  const foreignCert = signNodeCertificate(fx.otherRootSec, fx.otherRootPub, {
    nodePubKeyBytes: base64UrlToBytes(foreignId.nodePubKeyB64),
    label: "foreign-web",
    role: "web",
    variant: "blue",
    issuedAt: T0,
    expiresAt: T0 + 3_600_000,
  });
  const foreignNode = {
    ...foreignId,
    sec: base64UrlToBytes(foreignId.nodeSecretKeyB64),
    cert: foreignCert,
  };
  const foreignConn = await authClusterNode(h, clusterId, foreignNode, { serveWeb: true });
  assert.equal(foreignConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(foreignConn.serverWs.closeCode, 1008);

  // 6. Non-control node attempting to overwrite viewerKnockHash -> rejected auth_failed + 1008
  const rogueWebConn = await authClusterNode(h, clusterId, web1, {
    serveWeb: true,
    viewerKnockHash: "a".repeat(128),
  });
  assert.equal(rogueWebConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(rogueWebConn.serverWs.closeCode, 1008);

  // 7. Reconnecting with same nodeId sends node_replaced, closes old socket (1000), and fails over attached viewers
  const webConn1 = await authClusterNode(h, clusterId, web1, { serveWeb: true });
  assert.equal(webConn1.serverWs.sent.some((m) => m.type === "cluster-node-ready"), true);
  const { knockToken } = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const vOnWeb1 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vOnWeb1.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "12".repeat(32) });
  assert.equal(vOnWeb1.serverWs.sent.at(-1).targetNodeId, web1.nodeId);

  const webConn2 = await authClusterNode(h, clusterId, web1, { serveWeb: true });
  assert.equal(webConn1.serverWs.closed, true);
  assert.equal(webConn1.serverWs.closeCode, 1000);
  assert.equal(webConn1.serverWs.sent.at(-1).code, "node_replaced");
  assert.equal(vOnWeb1.serverWs.sent.at(-1).type, "cluster-host-failover");
  assert.equal(vOnWeb1.serverWs.sent.at(-1).reason, "node-replaced");
  assert.equal(webConn2.serverWs.sent.some((m) => m.type === "cluster-node-ready"), true);

  // 8. Mid-connection certificate expiry is enforced on next message (cert_invalid + 1008)
  const shortLived = fx.createNode({
    label: "short-web",
    role: "web",
    variant: "green",
    ttlMs: 30_000,
  });
  const shortConn = await authClusterNode(h, clusterId, shortLived, { serveWeb: true });
  assert.equal(shortConn.serverWs.sent.some((m) => m.type === "cluster-node-ready"), true);
  h.advanceTime(31_000);
  await h.send(shortConn.serverWs, { type: "ping" });
  assert.equal(shortConn.serverWs.sent.at(-1).code, "cert_invalid");
  assert.equal(shortConn.serverWs.closeCode, 1008);
});

test("live revocation kicks connected nodes (1008), triggers viewer cluster-host-failover, and blocks re-auth", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const h = createHarness({}, null, { startTime: T0 });
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const policyBlue = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    updatedAt: T0,
  });

  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary", revocationEpoch: 2 });
  const webBlue = fx.createNode({ label: "web-blue", role: "web", variant: "blue", revocationEpoch: 0 });
  const webGreen = fx.createNode({ label: "web-green", role: "web", variant: "green", revocationEpoch: 2 });

  const ctrlConn = await authClusterNode(h, clusterId, control, {
    serveWeb: false,
    viewerKnockHash,
    routingPolicy: policyBlue,
  });
  const blueConn = await authClusterNode(h, clusterId, webBlue, { serveWeb: true });
  const greenConn = await authClusterNode(h, clusterId, webGreen, { serveWeb: true });

  // Attach viewer -> routed to webBlue
  const viewer = await h.connect({
    clusterId,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(viewer.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "11".repeat(32),
  });
  const joined = viewer.serverWs.sent.at(-1);
  assert.equal(joined.type, "cluster-joined");
  assert.equal(joined.targetNodeId, webBlue.nodeId);
  assert.equal(joined.variant, "blue");

  // Control publishes revocation list epoch 1 revoking webBlue
  const rev1 = signRevocationList(fx.rootSec, fx.rootPub, {
    epoch: 1,
    revokedNodeIds: [webBlue.nodeId],
    updatedAt: T0 + 1000,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-revocation-update", revocationList: rev1 });

  // webBlue is immediately kicked with 1008
  assert.equal(blueConn.serverWs.closed, true);
  assert.equal(blueConn.serverWs.closeCode, 1008);
  assert.equal(blueConn.serverWs.sent.at(-1).code, "cert_invalid");

  // Viewer attached to webBlue receives cluster-host-failover with remainingWebNodes = 1
  const failover = viewer.serverWs.sent.at(-1);
  assert.equal(failover.type, "cluster-host-failover");
  assert.equal(failover.clusterId, clusterId);
  assert.equal(failover.failedNodeId, webBlue.nodeId);
  assert.equal(failover.reason, "node-offline");
  assert.equal(failover.remainingWebNodes, 1);

  // Surviving nodes receive full signed revocationList on revocation update topology broadcast
  const greenTopo = greenConn.serverWs.sent.at(-1);
  assert.equal(greenTopo.type, "cluster-topology");
  assert.equal(greenTopo.revocationEpoch, 1);
  assert.deepEqual(greenTopo.revocationList, rev1);
  assert.equal(greenTopo.nodes.some((n) => n.nodeId === webBlue.nodeId), false);
  assert.equal(greenTopo.nodes.some((n) => n.nodeId === webGreen.nodeId), true);

  // Revoked webBlue cannot re-authenticate
  const retryBlue = await authClusterNode(h, clusterId, webBlue, { serveWeb: true });
  assert.equal(retryBlue.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(retryBlue.serverWs.closeCode, 1008);

  // Rollback / replay revocation list (epoch 1 <= 1) is rejected
  await h.send(ctrlConn.serverWs, { type: "cluster-revocation-update", revocationList: rev1 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "revocation_rejected");

  // Cumulative revocation kicks ONLY revoked nodes; healthy unrevoked sibling nodes with older cert epoch STAY connected!
  const unrevokedSibling = fx.createNode({ label: "sibling-worker", role: "worker", variant: "primary", revocationEpoch: 1 });
  const siblingConn = await authClusterNode(h, clusterId, unrevokedSibling, { serveWeb: false });
  assert.equal(siblingConn.serverWs.closed, false);

  const selfRevokedNode = fx.createNode({ label: "self-rev", role: "web", variant: "canary", revocationEpoch: 1 });
  const rev2 = signRevocationList(fx.rootSec, fx.rootPub, {
    epoch: 2,
    revokedNodeIds: [webBlue.nodeId, selfRevokedNode.nodeId],
    updatedAt: T0 + 2000,
  });
  const selfRevConn = await authClusterNode(h, clusterId, selfRevokedNode, {
    serveWeb: true,
    revocationList: rev2,
  });
  assert.equal(selfRevConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(selfRevConn.serverWs.closeCode, 1008);
  assert.equal(siblingConn.serverWs.closed, false, "Unrevoked sibling node must remain connected across revList epoch bump");
  assert.equal(greenConn.serverWs.closed, false, "Healthy unrevoked web node must stay connected");
});

test("monotonic routing policy updates, viewer ZK knock, A/B sticky routing, ?variant override, reroute, failover, and strict target isolation", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const h = createHarness({}, null, { startTime: T0 });
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary" });
  const webBlue = fx.createNode({ label: "web-blue", role: "web", variant: "blue" });
  const webGreen = fx.createNode({ label: "web-green", role: "web", variant: "green" });

  const ctrlConn = await authClusterNode(h, clusterId, control, { serveWeb: false });
  const blueConn = await authClusterNode(h, clusterId, webBlue, { serveWeb: true });
  const greenConn = await authClusterNode(h, clusterId, webGreen, { serveWeb: true });

  // Update viewerKnockHash via control plane (rejected from non-control web node!)
  await h.send(blueConn.serverWs, { type: "cluster-viewer-knock-update", viewerKnockHash });
  assert.equal(blueConn.serverWs.sent.at(-1).code, "forbidden");

  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKnockHash });
  assert.deepEqual(ctrlConn.serverWs.sent.at(-1), { type: "cluster-viewer-knock-ok" });

  // 1. Viewer with invalid knockToken is rejected with unauthorized + 1008
  const badViewer = await h.connect({
    clusterId,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  await h.send(badViewer.serverWs, {
    type: "cluster-viewer-join",
    knockToken: "0".repeat(128),
    viewerSeedHex: "aa".repeat(32),
  });
  assert.equal(badViewer.serverWs.sent.at(-1).code, "unauthorized");
  assert.equal(badViewer.serverWs.closeCode, 1008);

  // 2. Monotonic routing policies: epoch 1 (blue-green) -> epoch 2 (ab-weighted) -> epoch 3 (manual-pin)
  const policy1 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    updatedAt: T0 + 100,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy1 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).type, "cluster-topology");
  assert.equal(ctrlConn.serverWs.sent.at(-1).routingPolicy.payload.policyEpoch, 1);

  // Viewer joins under blue-green (active blue)
  const vBlue = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vBlue.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "22".repeat(32),
  });
  const vBlueJoined = vBlue.serverWs.sent.at(-1);
  assert.equal(vBlueJoined.type, "cluster-joined");
  assert.equal(vBlueJoined.targetNodeId, webBlue.nodeId);
  assert.equal(vBlueJoined.variant, "blue");

  // Viewer with ?variant=green override routes directly to webGreen despite blue-green active=blue
  const vOverride = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vOverride.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "22".repeat(32),
    requestedVariant: "green",
  });
  const vOverrideJoined = vOverride.serverWs.sent.at(-1);
  assert.equal(vOverrideJoined.type, "cluster-joined");
  assert.equal(vOverrideJoined.targetNodeId, webGreen.nodeId);
  assert.equal(vOverrideJoined.variant, "green");

  // 3. Strict viewer target isolation, cluster admitted gate, & node-to-node / node-to-viewer signaling relay
  // Viewer -> assigned node answer before host offer is rejected (awaiting_approval)
  const blueMsgsBeforePreAdmit = blueConn.serverWs.sent.length;
  await h.send(vBlue.serverWs, {
    type: "signal",
    target: webBlue.nodeId,
    payload: { type: "answer", sdp: "v=0-pre-admit" },
  });
  assert.equal(vBlue.serverWs.sent.at(-1).code, "awaiting_approval");
  assert.equal(blueConn.serverWs.sent.length, blueMsgsBeforePreAdmit);

  // Viewer -> another viewer blocked (forbidden_target)
  const overrideMsgsBefore = vOverride.serverWs.sent.length;
  await h.send(vBlue.serverWs, {
    type: "signal",
    target: vOverrideJoined.peerId,
    payload: { type: "candidate", candidate: { candidate: "cand" } },
  });
  assert.equal(vBlue.serverWs.sent.at(-1).code, "forbidden_target");
  assert.equal(vOverride.serverWs.sent.length, overrideMsgsBefore);

  // Viewer -> non-assigned node blocked (forbidden_target)
  const greenMsgsBefore = greenConn.serverWs.sent.length;
  await h.send(vBlue.serverWs, {
    type: "signal",
    target: webGreen.nodeId,
    payload: { type: "answer", sdp: "v=0-wrong-node" },
  });
  assert.equal(vBlue.serverWs.sent.at(-1).code, "forbidden_target");
  assert.equal(greenConn.serverWs.sent.length, greenMsgsBefore);

  // Node -> assigned viewer offer admits viewer and relays offer
  await h.send(blueConn.serverWs, {
    type: "signal",
    target: vBlueJoined.peerId,
    payload: { type: "offer", sdp: "v=0-blue-offer" },
  });
  assert.deepEqual(vBlue.serverWs.sent.at(-1), {
    type: "signal",
    from: webBlue.nodeId,
    payload: { type: "offer", sdp: "v=0-blue-offer" },
  });

  // Viewer -> assigned node answer works after admission
  await h.send(vBlue.serverWs, {
    type: "signal",
    target: webBlue.nodeId,
    payload: { type: "answer", sdp: "v=0-cluster-answer", extra: "stripped" },
  });
  assert.deepEqual(blueConn.serverWs.sent.at(-1), {
    type: "signal",
    from: vBlueJoined.peerId,
    payload: { type: "answer", sdp: "v=0-cluster-answer" },
  });

  // Node -> non-assigned viewer blocked (forbidden_target)
  await h.send(greenConn.serverWs, {
    type: "signal",
    target: vBlueJoined.peerId,
    payload: { type: "offer", sdp: "v=0-hijack" },
  });
  assert.equal(greenConn.serverWs.sent.at(-1).code, "forbidden_target");

  // Node -> peer node offer/answer/candidate works
  await h.send(blueConn.serverWs, {
    type: "signal",
    target: webGreen.nodeId,
    payload: { type: "offer", sdp: "v=0-mesh-offer" },
  });
  assert.deepEqual(greenConn.serverWs.sent.at(-1), {
    type: "signal",
    from: webBlue.nodeId,
    payload: { type: "offer", sdp: "v=0-mesh-offer" },
  });
  await h.send(greenConn.serverWs, {
    type: "signal",
    target: webBlue.nodeId,
    payload: { type: "answer", sdp: "v=0-mesh-answer" },
  });
  assert.deepEqual(blueConn.serverWs.sent.at(-1), {
    type: "signal",
    from: webGreen.nodeId,
    payload: { type: "answer", sdp: "v=0-mesh-answer" },
  });

  // 4. Epoch 2: ab-weighted 50/50 sticky routing
  const policy2 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 2,
    mode: "ab-weighted",
    activeVariant: "blue",
    weights: { blue: 50, green: 50 },
    sticky: true,
    updatedAt: T0 + 200,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy2 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).routingPolicy.payload.mode, "ab-weighted");

  const variantCounts = { blue: 0, green: 0 };
  const firstSeedResults = new Map();
  for (let i = 0; i < 20; i++) {
    const seed = sha512Hex(`seed-${i}`).slice(0, 64);
    const vc = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
    await h.send(vc.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: seed });
    const j = vc.serverWs.sent.at(-1);
    assert.equal(j.type, "cluster-joined");
    variantCounts[j.variant] += 1;
    firstSeedResults.set(seed, j.variant);
    h.disconnect(vc.serverWs);
  }
  assert.ok(variantCounts.blue > 0 && variantCounts.green > 0, "A/B 50/50 must distribute across both variants");

  // Sticky check: rejoining with same seed picks identical variant
  for (const [seed, expectedVariant] of Array.from(firstSeedResults.entries()).slice(0, 5)) {
    const vc = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
    await h.send(vc.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: seed });
    assert.equal(vc.serverWs.sent.at(-1).variant, expectedVariant);
    h.disconnect(vc.serverWs);
  }

  // 5. Epoch 3: manual-pin to webGreen + rollback epoch rejection + cluster-reroute-viewers
  const policy3 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 3,
    mode: "manual-pin",
    activeVariant: "green",
    pinnedNodeId: webGreen.nodeId,
    updatedAt: T0 + 300,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy3 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).routingPolicy.payload.policyEpoch, 3);

  // Rollback (epoch 2) and replay (epoch 3) MUST be rejected
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy2 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "policy_rejected");
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy3 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "policy_rejected");

  // Non-control node cannot trigger cluster-reroute-viewers
  await h.send(blueConn.serverWs, { type: "cluster-reroute-viewers" });
  assert.equal(blueConn.serverWs.sent.at(-1).code, "forbidden");

  // Control triggers cluster-reroute-viewers: vBlue (on webBlue) migrates, vOverride (already on webGreen) stays!
  await h.send(ctrlConn.serverWs, { type: "cluster-reroute-viewers" });
  const rerouteFrame = vBlue.serverWs.sent.at(-1);
  assert.equal(rerouteFrame.type, "cluster-host-failover");
  assert.equal(rerouteFrame.failedNodeId, webBlue.nodeId);
  assert.equal(rerouteFrame.reason, "reroute");
  assert.equal(rerouteFrame.remainingWebNodes, 2);
  assert.equal(vOverride.serverWs.closed, false, "Viewer already on pinned node must stay connected");

  // 6. Draining + Blue-Green failover on node close
  const policy4 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 4,
    mode: "blue-green",
    activeVariant: "green",
    updatedAt: T0 + 400,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy4 });

  // Admit vOverride with a host offer so unexpected node WS drop keeps it open for liveness probe
  await h.send(greenConn.serverWs, {
    type: "signal",
    target: vOverrideJoined.peerId,
    payload: { type: "offer", sdp: "v=0-override-admit-offer" },
  });

  // Unexpected webGreen drop emits advisory node-signal-lost for admitted viewer without closing WS
  h.disconnect(greenConn.serverWs);
  const failFrame = vOverride.serverWs.sent.at(-1);
  assert.equal(failFrame.type, "cluster-host-failover");
  assert.equal(failFrame.failedNodeId, webGreen.nodeId);
  assert.equal(failFrame.reason, "node-signal-lost");
  assert.equal(failFrame.remainingWebNodes, 1);
  assert.equal(vOverride.serverWs.closed, false, "Unexpected node WS drop must keep admitted viewer WS open for P2P liveness probe");

  const vFailover = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vFailover.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "33".repeat(32),
  });
  assert.equal(vFailover.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(vFailover.serverWs.sent.at(-1).targetNodeId, webBlue.nodeId);

  // Mark webBlue draining -> new viewer gets host-offline + close 1000
  await h.send(blueConn.serverWs, { type: "cluster-node-state", draining: true });
  const vNoNodes = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vNoNodes.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "44".repeat(32),
  });
  assert.equal(vNoNodes.serverWs.sent.at(-1).type, "host-offline");
  assert.equal(vNoNodes.serverWs.closeCode, 1000);
});

test("single-use enrollment relay enforces Origin, knock proof, single joiner, signal relay, burn, and TTL expiry alarm", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const enrollClusterId = fx.root.clusterId;
  const { enrollId, enrollSecret } = generateEnrollmentSecret();
  const { enrollKnockToken, enrollKnockHash } = computeEnrollKnockPair(enrollSecret);
  const openProof1 = signEnrollOpenProof(fx.rootSec, fx.rootPub, {
    enrollId,
    enrollKnockHash,
    clusterId: enrollClusterId,
  });
  const sharedBackingStore = new Map();
  const h = createHarness({}, null, { startTime: T0, backingStore: sharedBackingStore });

  // 1. Both controller and joiner enforce HOST_ALLOWED_ORIGINS (viewer origin rejected with 403)
  const viewerOriginCtrl = await h.connect({
    enrollId,
    enrollClusterId,
    role: "controller",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(viewerOriginCtrl.res.status, 403);

  const viewerOriginJoiner = await h.connect({
    enrollId,
    enrollClusterId,
    role: "joiner",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(viewerOriginJoiner.res.status, 403);

  const badEnrollId = await h.connect({ enrollId: "enr_INVALID", enrollClusterId, role: "controller" });
  assert.equal(badEnrollId.res.status, 400);

  const missingClusterId = await h.connect({ enrollId, role: "controller" });
  assert.equal(missingClusterId.res.status, 400);

  // 2. Controller opens enrollment session with ttlMs clamped into 10_000..300_000
  const ctrl = await h.connect({ enrollId, enrollClusterId, role: "controller" });
  assert.equal(ctrl.res.status, 101);
  assert.equal(h.routedRooms.at(-1), `enroll:${enrollId}`);

  await h.send(ctrl.serverWs, {
    type: "enroll-open",
    enrollKnockHash,
    clusterId: enrollClusterId,
    rootPubKeyB64: openProof1.rootPubKeyB64,
    enrollOpenSigB64: openProof1.enrollOpenSigB64,
    ttlMs: 999_999, // clamped to ENROLL_MAX_TTL_MS = 300_000
  });
  const ready = ctrl.serverWs.sent.at(-1);
  assert.equal(ready.type, "enroll-ready");
  assert.equal(ready.enrollId, enrollId);
  assert.equal(ready.expiresAt, T0 + ENROLL_MAX_TTL_MS);
  assert.deepEqual(ready.iceServers, DEFAULT_ICE_SERVERS);
  assert.equal(h.ctx.alarmAt, T0 + ENROLL_MAX_TTL_MS);

  // 3. Joiner with wrong knock token is rejected (unauthorized + 1008)
  const badJoiner = await h.connect({ enrollId, enrollClusterId, role: "joiner" });
  assert.equal(badJoiner.res.status, 101);
  await h.send(badJoiner.serverWs, {
    type: "enroll-join",
    enrollKnockToken: "f".repeat(128),
    clusterId: enrollClusterId,
  });
  assert.equal(badJoiner.serverWs.sent.at(-1).code, "unauthorized");
  assert.equal(badJoiner.serverWs.closeCode, 1008);

  // 4. Legitimate joiner joins -> both sides notified
  const joiner = await h.connect({ enrollId, enrollClusterId, role: "joiner" });
  assert.equal(joiner.res.status, 101);
  await h.send(joiner.serverWs, {
    type: "enroll-join",
    enrollKnockToken,
    clusterId: enrollClusterId,
  });
  assert.deepEqual(joiner.serverWs.sent.at(-1), {
    type: "enroll-joined",
    enrollId,
    iceServers: DEFAULT_ICE_SERVERS,
  });
  assert.deepEqual(ctrl.serverWs.sent.at(-1), {
    type: "enroll-peer-joined",
    enrollId,
  });

  // Second concurrent joiner rejected (max 1 active joiner)
  const secondJoiner = await h.connect({ enrollId, enrollClusterId, role: "joiner" });
  await h.send(secondJoiner.serverWs, {
    type: "enroll-join",
    enrollKnockToken,
    clusterId: enrollClusterId,
  });
  assert.equal(secondJoiner.serverWs.sent.at(-1).code, "enroll_full");
  assert.equal(secondJoiner.serverWs.closeCode, 1008);

  // 5. Bidirectional sanitized signal relay (offer/answer/candidate)
  await h.send(ctrl.serverWs, {
    type: "signal",
    payload: { type: "offer", sdp: "v=0-enroll-offer", junk: true },
  });
  assert.deepEqual(joiner.serverWs.sent.at(-1), {
    type: "signal",
    from: "controller",
    payload: { type: "offer", sdp: "v=0-enroll-offer" },
  });

  await h.send(joiner.serverWs, {
    type: "signal",
    payload: { type: "answer", sdp: "v=0-enroll-answer", evil: 1 },
  });
  assert.deepEqual(ctrl.serverWs.sent.at(-1), {
    type: "signal",
    from: "joiner",
    payload: { type: "answer", sdp: "v=0-enroll-answer" },
  });

  await h.send(joiner.serverWs, {
    type: "signal",
    payload: { type: "candidate", candidate: { candidate: "cand-1", sdpMid: "0", sdpMLineIndex: 0 } },
  });
  assert.deepEqual(ctrl.serverWs.sent.at(-1), {
    type: "signal",
    from: "joiner",
    payload: { type: "candidate", candidate: { candidate: "cand-1", sdpMid: "0", sdpMLineIndex: 0 } },
  });

  // Joiner cannot burn
  await h.send(joiner.serverWs, { type: "enroll-burn" });
  assert.equal(joiner.serverWs.sent.at(-1).code, "unauthorized");

  // 6. Controller burns enrollment -> closes both sockets cleanly (1000) and persists burned = true
  await h.send(ctrl.serverWs, { type: "enroll-burn" });
  assert.equal(ctrl.serverWs.closed, true);
  assert.equal(ctrl.serverWs.closeCode, 1000);
  assert.equal(joiner.serverWs.closed, true);
  assert.equal(joiner.serverWs.closeCode, 1000);

  // 7. Permanent rejection after burn even on a fresh DO wake (cold cache, persisted storage only)
  const hCold = createHarness({}, null, { startTime: T0 + 5_000, backingStore: sharedBackingStore });
  const afterBurn = await hCold.connect({ enrollId, enrollClusterId, role: "joiner" });
  assert.equal(afterBurn.serverWs.sent.at(-1).code, "enroll_expired");
  assert.equal(afterBurn.serverWs.closeCode, 1008);

  // 8. TTL alarm test on a fresh enrollment session (clamped min TTL = 10_000)
  const gen2 = generateEnrollmentSecret();
  const pair2 = computeEnrollKnockPair(gen2.enrollSecret);
  const openProof2 = signEnrollOpenProof(fx.rootSec, fx.rootPub, {
    enrollId: gen2.enrollId,
    enrollKnockHash: pair2.enrollKnockHash,
    clusterId: enrollClusterId,
  });
  const h2 = createHarness({}, null, { startTime: T0 });
  const ctrl2 = await h2.connect({ enrollId: gen2.enrollId, enrollClusterId, role: "controller" });
  await h2.send(ctrl2.serverWs, {
    type: "enroll-open",
    enrollKnockHash: pair2.enrollKnockHash,
    clusterId: enrollClusterId,
    rootPubKeyB64: openProof2.rootPubKeyB64,
    enrollOpenSigB64: openProof2.enrollOpenSigB64,
    ttlMs: 1_000, // clamped to ENROLL_MIN_TTL_MS = 10_000
  });
  assert.equal(ctrl2.serverWs.sent.at(-1).expiresAt, T0 + ENROLL_MIN_TTL_MS);

  h2.advanceTime(ENROLL_MIN_TTL_MS);
  await h2.runAlarm();
  assert.equal(ctrl2.serverWs.closed, true);
  assert.equal(ctrl2.serverWs.closeCode, 1008);
  assert.equal(ctrl2.serverWs.sent.at(-1).code, "enroll_expired");

  // Reconnect after alarm expiry permanently rejected
  const postExpiry = await h2.connect({ enrollId: gen2.enrollId, enrollClusterId, role: "controller" });
  assert.equal(postExpiry.serverWs.sent.at(-1).code, "enroll_expired");
  assert.equal(postExpiry.serverWs.closeCode, 1008);

  // 9. Unburned joiner disconnect sends enroll-peer-left to controller so controller resets its pc
  const gen3 = generateEnrollmentSecret();
  const pair3 = computeEnrollKnockPair(gen3.enrollSecret);
  const openProof3 = signEnrollOpenProof(fx.rootSec, fx.rootPub, {
    enrollId: gen3.enrollId,
    enrollKnockHash: pair3.enrollKnockHash,
    clusterId: enrollClusterId,
  });
  const h3 = createHarness({}, null, { startTime: T0 });
  const ctrl3 = await h3.connect({ enrollId: gen3.enrollId, enrollClusterId, role: "controller" });
  await h3.send(ctrl3.serverWs, {
    type: "enroll-open",
    enrollKnockHash: pair3.enrollKnockHash,
    clusterId: enrollClusterId,
    rootPubKeyB64: openProof3.rootPubKeyB64,
    enrollOpenSigB64: openProof3.enrollOpenSigB64,
  });
  const join3 = await h3.connect({ enrollId: gen3.enrollId, enrollClusterId, role: "joiner" });
  await h3.send(join3.serverWs, {
    type: "enroll-join",
    enrollKnockToken: pair3.enrollKnockToken,
    clusterId: enrollClusterId,
  });
  h3.disconnect(join3.serverWs);
  assert.equal(ctrl3.serverWs.sent.at(-1).type, "enroll-peer-left");
  assert.equal(ctrl3.serverWs.sent.at(-1).enrollId, gen3.enrollId);
});

test("HIGH-1 role serveWeb guard, HIGH-5 pipelined auth lock, control-only updates, and per-DO ML-DSA rate limit", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const h = createHarness({}, null, { startTime: T0 });
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  assert.equal(canServeWebRole("web"), true);
  assert.equal(canServeWebRole("control"), true);
  assert.equal(canServeWebRole("db"), false);
  assert.equal(canServeWebRole("worker"), false);

  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary" });
  const dbNode = fx.createNode({ label: "db-1", role: "db", variant: "primary" });
  const workerNode = fx.createNode({ label: "worker-1", role: "worker", variant: "primary" });
  const webNode = fx.createNode({ label: "web-1", role: "web", variant: "blue" });

  const ctrlConn = await authClusterNode(h, clusterId, control, { serveWeb: false, viewerKnockHash });
  const dbConn = await authClusterNode(h, clusterId, dbNode, { serveWeb: true });
  const workerConn = await authClusterNode(h, clusterId, workerNode, { serveWeb: true });

  // HIGH-1: db and worker nodes MUST NOT become serveWeb even if they pass serveWeb: true
  const dbTopo = dbConn.serverWs.sent.at(-1);
  assert.equal(dbTopo.nodes.find((n) => n.nodeId === dbNode.nodeId).serveWeb, false);
  const workerTopo = workerConn.serverWs.sent.at(-1);
  assert.equal(workerTopo.nodes.find((n) => n.nodeId === workerNode.nodeId).serveWeb, false);

  // db/worker trying cluster-node-state { serveWeb: true } gets forbidden
  await h.send(dbConn.serverWs, { type: "cluster-node-state", serveWeb: true });
  assert.equal(dbConn.serverWs.sent.at(-1).code, "forbidden");
  await h.send(workerConn.serverWs, { type: "cluster-node-state", serveWeb: true });
  assert.equal(workerConn.serverWs.sent.at(-1).code, "forbidden");

  // Viewer cannot be routed to db/worker -> host-offline
  const v0 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v0.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(v0.serverWs.sent.at(-1).type, "host-offline");

  // HIGH-5: Non-control web node cannot call cluster-policy-update or cluster-revocation-update
  const webConn = await authClusterNode(h, clusterId, webNode, { serveWeb: true });
  const policy1 = signRoutingPolicy(fx.rootSec, fx.rootPub, { policyEpoch: 1, updatedAt: T0 });
  const rev1 = signRevocationList(fx.rootSec, fx.rootPub, { epoch: 1, revokedNodeIds: [], updatedAt: T0 });
  await h.send(webConn.serverWs, { type: "cluster-policy-update", routingPolicy: policy1 });
  assert.equal(webConn.serverWs.sent.at(-1).code, "forbidden");
  await h.send(webConn.serverWs, { type: "cluster-revocation-update", revocationList: rev1 });
  assert.equal(webConn.serverWs.sent.at(-1).code, "forbidden");

  // HIGH-5: Tampered policy signature from control node rejects AND closes 1008
  const tamperedPolicy = {
    payload: { ...policy1.payload, activeVariant: "green" },
    sigB64: policy1.sigB64,
  };
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: tamperedPolicy });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "policy_rejected");
  assert.equal(ctrlConn.serverWs.closeCode, 1008);

  // HIGH-5: Pipelined concurrent cluster-node-auth frames on the same socket reject second immediately with 1008
  const slowStore = new Map();
  let releaseGet;
  const hPipe = createHarness({}, null, { startTime: T0, backingStore: slowStore });
  const origGet = hPipe.ctx.storage.get;
  let firstGetPaused = false;
  hPipe.ctx.storage.get = async (k) => {
    if (!firstGetPaused) {
      firstGetPaused = true;
      await new Promise((r) => { releaseGet = r; });
    }
    return origGet(k);
  };
  const pipeConn = await hPipe.connect({ clusterId, role: "node" });
  const pipeChal = pipeConn.serverWs.sent.at(-1);
  const pipeSig = signChallenge(webNode.sec, {
    purpose: "signal-node-auth",
    clusterId,
    nodeId: webNode.nodeId,
    nonce: pipeChal.nonce,
    ts: T0,
  });
  const p1 = hPipe.send(pipeConn.serverWs, {
    type: "cluster-node-auth",
    cert: webNode.cert,
    challengeSigB64: pipeSig,
    ts: T0,
    serveWeb: true,
  });
  // Second pipelined auth frame while first is awaiting storage
  await hPipe.send(pipeConn.serverWs, {
    type: "cluster-node-auth",
    cert: webNode.cert,
    challengeSigB64: pipeSig,
    ts: T0,
    serveWeb: true,
  });
  assert.equal(pipeConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(pipeConn.serverWs.closeCode, 1008);
  releaseGet();
  await p1;

  // HIGH-5: Per-DO ML-DSA verification rate limiter (MAX_MLDSA_VERIFIES_PER_WINDOW = 20 / 10s)
  const hRate = createHarness({}, null, { startTime: T0 });
  let rateLimitedHit = false;
  for (let i = 0; i < MAX_MLDSA_VERIFIES_PER_WINDOW + 5; i++) {
    const c = await hRate.connect({ clusterId, role: "node" });
    if (c.res.status !== 101) continue;
    await hRate.send(c.serverWs, {
      type: "cluster-node-auth",
      cert: { payload: {}, sigB64: "bad" },
      challengeSigB64: "bad",
      ts: T0,
    });
    if (c.serverWs.sent.at(-1)?.code === "rate_limited") {
      rateLimitedHit = true;
      assert.equal(c.serverWs.closeCode, 1008);
      break;
    }
  }
  assert.equal(rateLimitedHit, true, "Per-DO ML-DSA rate limiter must trip after 20 verifies in 10s");

  // Budget resets after MLDSA_RATE_WINDOW_MS
  hRate.advanceTime(MLDSA_RATE_WINDOW_MS + 1);
  const afterReset = await authClusterNode(hRate, clusterId, control, { serveWeb: false, viewerKnockHash });
  assert.equal(afterReset.serverWs.sent.some((m) => m.type === "cluster-node-ready"), true);
});

test("signed monotonic viewerKeyPolicy, viewerKeyEpoch routing gate, key rotation kick, and readyForWeb", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const h = createHarness({}, null, { startTime: T0 });
  const clusterId = fx.root.clusterId;

  const key1 = "viewer_secret_epoch_1_0123456789abcdef";
  const key2 = "viewer_secret_epoch_2_fedcba9876543210";
  const kp1 = computeClusterKnockPair(clusterId, key1);
  const kp2 = computeClusterKnockPair(clusterId, key2);

  const vkp1 = signTestViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 1,
    viewerKnockHash: kp1.viewerKnockHash,
    updatedAt: T0,
  });
  const vkp2 = signTestViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 2,
    viewerKnockHash: kp2.viewerKnockHash,
    updatedAt: T0 + 1000,
  });

  // Direct verifyViewerKeyPolicy checks
  assert.equal(verifyViewerKeyPolicy(vkp1, { expectedClusterId: clusterId, currentEpoch: 0 }).ok, true);
  assert.equal(
    verifyViewerKeyPolicy(vkp1, { expectedClusterId: clusterId, currentEpoch: 1, requireStrictlyNewer: true }).ok,
    false
  );
  assert.equal(
    verifyViewerKeyPolicy({ payload: { ...vkp1.payload, keyEpoch: 9 }, sigB64: vkp1.sigB64 }, { expectedClusterId: clusterId }).ok,
    false
  );

  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary" });
  const web1 = fx.createNode({ label: "web-1", role: "web", variant: "blue" });

  const ctrlConn = await authClusterNode(h, clusterId, control, {
    serveWeb: false,
    viewerKeyPolicy: vkp1,
  });
  assert.deepEqual(ctrlConn.serverWs.sent.find((m) => m.type === "cluster-node-ready").viewerKeyPolicy, vkp1);

  // Node connects with readyForWeb: false -> NOT routable until cluster-node-state { serveWeb: true }
  const webConn = await authClusterNode(h, clusterId, web1, {
    serveWeb: true,
    readyForWeb: false,
    viewerKeyEpoch: 1,
  });
  const earlyViewer = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(earlyViewer.serverWs, { type: "cluster-viewer-join", knockToken: kp1.knockToken });
  assert.equal(earlyViewer.serverWs.sent.at(-1).type, "host-offline", "readyForWeb=false node must not receive viewers yet");

  // Once P2pHost is ready, node announces serveWeb: true
  await h.send(webConn.serverWs, { type: "cluster-node-state", serveWeb: true });
  const v1 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v1.serverWs, { type: "cluster-viewer-join", knockToken: kp1.knockToken });
  const v1Joined = v1.serverWs.sent.at(-1);
  assert.equal(v1Joined.type, "cluster-joined");
  assert.equal(v1Joined.targetNodeId, web1.nodeId);

  // Compact topology check: routine viewer join topology omits full signed policies
  const routineTopo = ctrlConn.serverWs.sent.at(-1);
  assert.equal(routineTopo.type, "cluster-topology");
  assert.equal(routineTopo.viewerKeyEpoch, 1);
  assert.equal(routineTopo.routingPolicy, undefined);
  assert.equal(routineTopo.revocationList, undefined);

  // Control rotates to signed viewerKeyPolicy epoch 2 -> kicks v1 with 1008 and notifies web1 peer-left!
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKeyPolicy: vkp2 });
  assert.equal(v1.serverWs.closed, true);
  assert.equal(v1.serverWs.closeCode, 1008);
  assert.equal(v1.serverWs.sent.at(-1).code, "viewer_key_rotated");
  assert.equal(webConn.serverWs.sent.some((m) => m.type === "peer-left" && m.peerId === v1Joined.peerId), true);
  assert.equal(ctrlConn.serverWs.sent.some((m) => m.type === "cluster-viewer-knock-ok" && m.keyEpoch === 2), true);

  // Rollback to epoch 1 and downgrade to unsigned viewerKnockHash are both rejected!
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKeyPolicy: vkp1 });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "viewer_key_rejected");
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKnockHash: kp1.viewerKnockHash });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "viewer_key_rejected");

  // Viewer with epoch-2 key cannot route to web1 while web1 is still on viewerKeyEpoch: 1!
  const v2StaleNode = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v2StaleNode.serverWs, { type: "cluster-viewer-join", knockToken: kp2.knockToken });
  assert.equal(v2StaleNode.serverWs.sent.at(-1).type, "host-offline");

  // web1 upgrades to viewerKeyEpoch: 2 -> epoch-2 viewer now connects cleanly (and preserves serveWeb: true!)
  await h.send(webConn.serverWs, { type: "cluster-node-state", viewerKeyEpoch: 2 });
  const v2Ok = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v2Ok.serverWs, { type: "cluster-viewer-join", knockToken: kp2.knockToken });
  assert.equal(v2Ok.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(v2Ok.serverWs.sent.at(-1).targetNodeId, web1.nodeId);

  // Reattach signaling socket for live viewer succeeds without emitting duplicate peer-joined
  const peerJoinedCountBefore = webConn.serverWs.sent.filter((m) => m.type === "peer-joined").length;
  const reattachWs = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(reattachWs.serverWs, {
    type: "cluster-viewer-join",
    knockToken: kp2.knockToken,
    reattach: true,
    currentTargetNodeId: web1.nodeId,
  });
  assert.equal(reattachWs.serverWs.sent.at(-1).type, "cluster-reattached");
  assert.equal(webConn.serverWs.sent.filter((m) => m.type === "peer-joined").length, peerJoinedCountBefore);
});

test("DO alarm expired-node eviction, storage fail-closed, per-node viewer cap, clock skew, and reroute safety", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  // 1. 5 min clock skew tolerance on notBefore and challenge age, zero expiry grace
  const skewedNode = fx.createNode({ label: "skew-web", role: "web", variant: "blue", issuedAt: T0, ttlMs: 600_000 });
  assert.equal(
    verifyNodeCertificate(skewedNode.cert, { expectedClusterId: clusterId, now: T0 - 250_000 }).ok,
    true,
    "notBefore within 5 min clock skew must pass"
  );
  assert.equal(
    verifyNodeCertificate(skewedNode.cert, { expectedClusterId: clusterId, now: T0 + 600_001 }).ok,
    false,
    "expiresAt must remain strictly zero-grace"
  );
  const chalSig = signChallenge(skewedNode.sec, {
    purpose: "signal-node-auth",
    clusterId,
    nodeId: skewedNode.nodeId,
    nonce: "a".repeat(64),
    ts: T0,
  });
  assert.equal(
    verifyChallenge(chalSig, skewedNode.pub, {
      purpose: "signal-node-auth",
      clusterId,
      nodeId: skewedNode.nodeId,
      nonce: "a".repeat(64),
      ts: T0,
      now: T0 + 250_000,
    }).ok,
    true,
    "challenge within 5 min maxAgeMs must pass"
  );

  // 2. MEDIUM-1: DO alarm schedules for certExpiresAt and evicts expired node + fails over viewer
  const h = createHarness({}, null, { startTime: T0 });
  const control = fx.createNode({ label: "ctrl", role: "control", variant: "primary", ttlMs: 3_600_000 });
  const shortWeb = fx.createNode({ label: "short-web", role: "web", variant: "blue", ttlMs: 25_000 });
  const longWeb = fx.createNode({ label: "long-web", role: "web", variant: "green", ttlMs: 3_600_000 });

  const ctrlConn = await authClusterNode(h, clusterId, control, { serveWeb: false, viewerKnockHash });
  const shortConn = await authClusterNode(h, clusterId, shortWeb, { serveWeb: true });
  await authClusterNode(h, clusterId, longWeb, { serveWeb: true });
  assert.equal(h.ctx.alarmAt, shortWeb.cert.payload.expiresAt + 1);

  const vOnShort = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vOnShort.serverWs, { type: "cluster-viewer-join", knockToken, requestedVariant: "blue" });
  assert.equal(vOnShort.serverWs.sent.at(-1).targetNodeId, shortWeb.nodeId);

  h.advanceTime(25_001);
  const reaped = await h.runAlarm();
  assert.equal(reaped, 1);
  assert.equal(shortConn.serverWs.closed, true);
  assert.equal(shortConn.serverWs.closeCode, 1008);
  assert.equal(vOnShort.serverWs.sent.at(-1).type, "cluster-host-failover");
  assert.equal(vOnShort.serverWs.sent.at(-1).remainingWebNodes, 1);

  // 3. MAX_VIEWERS_PER_NODE = 10 skips full node (blue1) and overflows to blue2
  const blue1 = fx.createNode({ label: "blue-1", role: "web", variant: "blue", issuedAt: h.getNow(), ttlMs: 3_600_000 });
  const blue2 = fx.createNode({ label: "blue-2", role: "web", variant: "blue", issuedAt: h.getNow(), ttlMs: 3_600_000 });
  await authClusterNode(h, clusterId, blue1, { serveWeb: true });
  const capPolicy = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    updatedAt: h.getNow(),
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: capPolicy });

  // Fill blue1 to MAX_VIEWERS_PER_NODE (10)
  for (let i = 0; i < MAX_VIEWERS_PER_NODE; i++) {
    const vc = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
    await h.send(vc.serverWs, { type: "cluster-viewer-join", knockToken, requestedVariant: "blue" });
    assert.equal(vc.serverWs.sent.at(-1).targetNodeId, blue1.nodeId);
  }
  // 11th viewer with only blue1 full (longWeb is green) overflows to longWeb!
  const v11 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v11.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(v11.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(v11.serverWs.sent.at(-1).targetNodeId, longWeb.nodeId);

  // Add blue2 -> next blue-requested viewer goes to blue2 because blue1 is capped at 10
  await authClusterNode(h, clusterId, blue2, { serveWeb: true });
  const v12 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v12.serverWs, { type: "cluster-viewer-join", knockToken, requestedVariant: "blue" });
  assert.equal(v12.serverWs.sent.at(-1).targetNodeId, blue2.nodeId);

  // 4. manual-pin reroute does NOT kick viewers on healthy fallback when pinned node is offline,
  //    and reroute returns early without kicking viewers when 0 healthy web nodes exist.
  const offlinePinId = fx.createNode({ label: "offline-pin", role: "web", variant: "blue", issuedAt: h.getNow() }).nodeId;
  const offlinePinPolicy = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 2,
    mode: "manual-pin",
    activeVariant: "blue",
    pinnedNodeId: offlinePinId,
    updatedAt: h.getNow() + 10,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: offlinePinPolicy });
  await h.send(ctrlConn.serverWs, { type: "cluster-reroute-viewers" });
  assert.equal(v12.serverWs.closed, false, "Healthy viewer must NOT be kicked when manual-pin target is offline");

  // sticky=false uses fresh random seed in selectRouteTarget
  const nonStickyPolicy = {
    mode: "ab-weighted",
    clusterId,
    weights: { blue: 50, green: 50 },
    sticky: false,
  };
  const seenVariants = new Set();
  for (let i = 0; i < 40; i++) {
    const picked = selectRouteTarget(
      nonStickyPolicy,
      [
        { nodeId: blue1.nodeId, variant: "blue", viewerCount: 0 },
        { nodeId: longWeb.nodeId, variant: "green", viewerCount: 0 },
      ],
      { viewerSeedHex: "fixed-seed-same-every-call" }
    );
    seenVariants.add(picked.variant);
  }
  assert.equal(seenVariants.size, 2, "sticky=false must distribute across variants even with identical viewerSeedHex");

  // 5. MEDIUM-3: Storage failure fails closed (1011 / 503) WITHOUT poisoning cache!
  const hFail = createHarness({}, null, { startTime: T0 });
  const backingGet = hFail.ctx.storage.get;
  let shouldFailStorage = true;
  hFail.ctx.storage.get = async (k) => {
    if (shouldFailStorage) throw new Error("Simulated DO storage outage");
    return backingGet(k);
  };
  const failConn = await authClusterNode(hFail, clusterId, control, { serveWeb: false });
  assert.equal(failConn.serverWs.sent.at(-1).code, "storage_error");
  assert.equal(failConn.serverWs.closeCode, 1011);

  // Once storage recovers, cache was NOT poisoned with empty state
  shouldFailStorage = false;
  await hFail.ctx.storage.put("clusterViewerKnockHash", viewerKnockHash);
  const recoverConn = await authClusterNode(hFail, clusterId, control, { serveWeb: true });
  assert.equal(recoverConn.serverWs.sent.some((m) => m.type === "cluster-node-ready"), true);
  const recoverViewer = await hFail.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await hFail.send(recoverViewer.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(recoverViewer.serverWs.sent.at(-1).type, "cluster-joined");

  // Enroll storage outage returns 503 fail-closed
  const hEnrollFail = createHarness({}, null, { startTime: T0 });
  hEnrollFail.ctx.storage.get = async () => { throw new Error("Simulated storage outage"); };
  const enrollGen = generateEnrollmentSecret();
  const enrollOutageRes = await hEnrollFail.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: clusterId,
    role: "controller",
  });
  assert.equal(enrollOutageRes.res.status, 503);
});

function signTestRoutingPolicyWithSlots(
  rootSec,
  rootPub,
  {
    clusterId,
    policyEpoch,
    mode = "blue-green",
    activeVariant = "blue",
    weights = { blue: 100, green: 0 },
    sticky = true,
    pinnedNodeId = null,
    nodeSlots,
    updatedAt,
  }
) {
  const payload = {
    v: 1,
    clusterId,
    rootPubKeyB64: bytesToBase64Url(rootPub),
    policyEpoch,
    mode,
    activeVariant,
    weights,
    sticky,
    pinnedNodeId,
    updatedAt,
    ...(nodeSlots !== undefined ? { nodeSlots } : {}),
  };
  const dom = new TextEncoder().encode("phx-route-policy-v1\0");
  const msg = concatBytes(dom, new TextEncoder().encode(jcsStringify(payload)));
  const sig = ml_dsa87.sign(msg, rootSec);
  return { payload, sigB64: bytesToBase64Url(sig) };
}

test("dynamic routingPolicy.payload.nodeSlots validates cleanly and moves live nodes between blue/green/canary without re-enrolling", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const control = fx.createNode({ label: "control-1", role: "control", variant: "primary" });
  const web1 = fx.createNode({ label: "web-1", role: "web", variant: "blue" });
  const web2 = fx.createNode({ label: "web-2", role: "web", variant: "primary" });

  // 1. Unit validation of nodeSlots (valid map, omitted backwards-compat, invalid nodeId/slot/type/count)
  const validWithSlots = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    activeVariant: "blue",
    nodeSlots: { [web1.nodeId]: "blue", [web2.nodeId]: "green" },
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(validWithSlots, { expectedClusterId: clusterId }).ok, true);

  const validWithoutSlots = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    activeVariant: "blue",
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(validWithoutSlots, { expectedClusterId: clusterId }).ok, true);

  const badNodeIdPolicy = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    nodeSlots: { INVALID_NODE_ID: "blue" },
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(badNodeIdPolicy, { expectedClusterId: clusterId }).ok, false);

  const badSlotPolicy = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    nodeSlots: { [web1.nodeId]: "primary" },
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(badSlotPolicy, { expectedClusterId: clusterId }).ok, false);

  const arraySlotsPolicy = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    nodeSlots: ["blue"],
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(arraySlotsPolicy, { expectedClusterId: clusterId }).ok, false);

  const tooManySlots = {};
  for (let i = 0; i < 33; i++) {
    const id = fx.createNode({ label: `n-${i}`, role: "web", variant: "primary" }).nodeId;
    tooManySlots[id] = "blue";
  }
  const overLimitPolicy = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 1,
    nodeSlots: tooManySlots,
    updatedAt: T0,
  });
  assert.equal(verifyRoutingPolicy(overLimitPolicy, { expectedClusterId: clusterId }).ok, false);

  // getEffectiveNodeVariant checks
  assert.equal(getEffectiveNodeVariant({ nodeId: web2.nodeId, variant: "primary" }, validWithSlots), "green");
  assert.equal(getEffectiveNodeVariant({ nodeId: control.nodeId, variant: "primary" }, validWithSlots), "primary");

  // 2. Live cluster routing: reassign web1 from blue -> green and web2 from primary -> blue via cluster-policy-update
  const h = createHarness({}, null, { startTime: T0 });
  const ctrlConn = await authClusterNode(h, clusterId, control, {
    serveWeb: false,
    viewerKnockHash,
    routingPolicy: validWithSlots,
  });
  const web1Conn = await authClusterNode(h, clusterId, web1, { serveWeb: true });
  const web2Conn = await authClusterNode(h, clusterId, web2, { serveWeb: true });

  const topo1 = ctrlConn.serverWs.sent.at(-1);
  assert.equal(topo1.nodes.find((n) => n.nodeId === web1.nodeId).variant, "blue");
  assert.equal(topo1.nodes.find((n) => n.nodeId === web1.nodeId).certVariant, "blue");
  assert.equal(topo1.nodes.find((n) => n.nodeId === web2.nodeId).variant, "green");
  assert.equal(topo1.nodes.find((n) => n.nodeId === web2.nodeId).certVariant, "primary");

  // Viewer joins under epoch 1 (activeVariant = blue) -> routes to web1
  const v1 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v1.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "aa".repeat(32) });
  assert.equal(v1.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(v1.serverWs.sent.at(-1).targetNodeId, web1.nodeId);
  assert.equal(v1.serverWs.sent.at(-1).variant, "blue");

  // Control updates nodeSlots at epoch 2: move web1 -> green and web2 -> blue (no re-enrollment!)
  const swappedPolicy = signTestRoutingPolicyWithSlots(fx.rootSec, fx.rootPub, {
    clusterId,
    policyEpoch: 2,
    activeVariant: "blue",
    nodeSlots: { [web1.nodeId]: "green", [web2.nodeId]: "blue" },
    updatedAt: T0 + 1000,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-policy-update", routingPolicy: swappedPolicy });
  const topo2 = ctrlConn.serverWs.sent.at(-1);
  assert.equal(topo2.type, "cluster-topology");
  assert.equal(topo2.nodes.find((n) => n.nodeId === web1.nodeId).variant, "green");
  assert.equal(topo2.nodes.find((n) => n.nodeId === web1.nodeId).certVariant, "blue");
  assert.equal(topo2.nodes.find((n) => n.nodeId === web2.nodeId).variant, "blue");
  assert.equal(topo2.nodes.find((n) => n.nodeId === web2.nodeId).certVariant, "primary");

  // New default viewer now routes to web2 (newly assigned blue slot!)
  const v2 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v2.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "bb".repeat(32) });
  const v2Joined = v2.serverWs.sent.at(-1);
  assert.equal(v2Joined.type, "cluster-joined");
  assert.equal(v2Joined.targetNodeId, web2.nodeId);
  assert.equal(v2Joined.variant, "blue");
  assert.equal(web2Conn.serverWs.sent.some((m) => m.type === "peer-joined" && m.peerId === v2Joined.peerId && m.variant === "blue"), true);

  // Viewer requesting ?variant=green now routes to web1 (dynamically reassigned to green!)
  const vGreen = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vGreen.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    viewerSeedHex: "cc".repeat(32),
    requestedVariant: "green",
  });
  const vGreenJoined = vGreen.serverWs.sent.at(-1);
  assert.equal(vGreenJoined.targetNodeId, web1.nodeId);
  assert.equal(vGreenJoined.variant, "green");
  assert.equal(web1Conn.serverWs.sent.some((m) => m.type === "peer-joined" && m.peerId === vGreenJoined.peerId && m.variant === "green"), true);

  // cluster-reroute-viewers migrates v1 (still on web1 which moved to green) while keeping v2 (on blue) and vGreen (requested green)
  await h.send(ctrlConn.serverWs, { type: "cluster-reroute-viewers" });
  assert.equal(v1.serverWs.sent.at(-1).type, "cluster-host-failover");
  assert.equal(v1.serverWs.sent.at(-1).reason, "reroute");
  assert.equal(v1.serverWs.sent.at(-1).failedNodeId, web1.nodeId);
  assert.equal(v2.serverWs.closed, false);
  assert.equal(vGreen.serverWs.closed, false);
});

test("CLUSTER_SUBDOMAIN_BASE_HOST locks prod cluster viewers exclusively to https://<clusterId>.phx.direct", async () => {
  const T0 = 1_780_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const otherFx = makeTestClusterFixture(T0 + 1);
  const clusterId = fx.root.clusterId;
  const otherClusterId = otherFx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const enrollGen = generateEnrollmentSecret();

  // 1. Direct helper checks
  assert.equal(parseClusterSubdomainBaseHost("phx.direct"), "phx.direct");
  assert.equal(parseClusterSubdomainBaseHost("  PHX.DIRECT  "), "phx.direct");
  assert.equal(parseClusterSubdomainBaseHost(""), null);
  assert.equal(parseClusterSubdomainBaseHost("*.phx.direct"), null);
  assert.equal(parseClusterSubdomainBaseHost("https://phx.direct"), null);
  assert.equal(parseClusterSubdomainBaseHost("localhost"), null);
  assert.equal(parseClusterSubdomainBaseHost("phx.direct:443"), null);

  const prodEnv = {
    ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
    HOST_ALLOWED_ORIGINS: "https://phx.page",
    CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
  };
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${clusterId}.phx.direct`, clusterId, prodEnv), true);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${otherClusterId}.phx.direct`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${clusterId.toUpperCase()}.phx.direct`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${clusterId}.PHX.DIRECT`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`http://${clusterId}.phx.direct`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${clusterId}.phx.direct:8443`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://${clusterId}.phx.direct/`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://evil.${clusterId}.phx.direct`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin(`https://user@${clusterId}.phx.direct`, clusterId, prodEnv), false);
  assert.equal(isAllowedClusterViewerSubdomainOrigin("https://phx.direct", clusterId, prodEnv), false);

  // 2. Full worker and DO harness in prod subdomain mode
  const h = createHarness(prodEnv, null, { startTime: T0 });
  const control = fx.createNode({ label: "ctrl-1", role: "control", variant: "blue" });
  await authClusterNode(h, clusterId, control, {
    serveWeb: true,
    viewerKnockHash,
    origin: "https://phx.page",
  });

  // Exact matching subdomain origin succeeds for ?cluster=<id>&role=viewer and joins cluster
  const okViewer = await h.connect({
    clusterId,
    role: "viewer",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(okViewer.res.status, 101);
  await h.send(okViewer.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(okViewer.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(okViewer.serverWs.sent.at(-1).targetNodeId, control.nodeId);

  // Different cluster subdomain origin is 403 Forbidden
  const crossClusterViewer = await h.connect({
    clusterId,
    role: "viewer",
    origin: `https://${otherClusterId}.phx.direct`,
  });
  assert.equal(crossClusterViewer.res.status, 403);

  // Prod locks cluster viewers exclusively to <clusterId>.phx.direct (rejects live.phx.page and phx.page)
  for (const disallowedProdOrigin of [
    "https://live.phx.page",
    "https://phx.page",
    `https://evil.${clusterId}.phx.direct`,
    `https://${clusterId}.evil.phx.direct`,
    "https://phx.direct",
    `http://${clusterId}.phx.direct`,
    `https://${clusterId}.phx.direct:8443`,
    `https://${clusterId}.phx.direct:443`,
    `https://${clusterId.toUpperCase()}.phx.direct`,
    `https://${clusterId}.PHX.DIRECT`,
    `https://user@${clusterId}.phx.direct`,
    `https://${clusterId}.phx.direct/`,
  ]) {
    const blocked = await h.connect({
      clusterId,
      role: "viewer",
      origin: disallowedProdOrigin,
    });
    assert.equal(
      blocked.res.status,
      403,
      `Expected 403 for cluster viewer from origin ${disallowedProdOrigin}`
    );
  }

  // Subdomain origin is strictly 403 for node, enroll, room, and missing role
  const subAsNode = await h.connect({
    clusterId,
    role: "node",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subAsNode.res.status, 403);

  const subAsEnrollCtrl = await h.connect({
    enrollId: enrollGen.enrollId,
    role: "controller",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subAsEnrollCtrl.res.status, 403);

  const subAsEnrollJoiner = await h.connect({
    enrollId: enrollGen.enrollId,
    role: "joiner",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subAsEnrollJoiner.res.status, 403);

  const subAsRoomViewer = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subAsRoomViewer.res.status, 403);

  const subAsRoomHost = await h.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subAsRoomHost.res.status, 403);

  const subNoRole = await h.connect({
    clusterId,
    role: null,
    origin: `https://${clusterId}.phx.direct`,
  });
  assert.equal(subNoRole.res.status, 403);

  // Parameter pollution attempts with matching subdomain origin are 403 Forbidden
  for (const pollutedQuery of [
    `cluster=${clusterId}&cluster=${otherClusterId}&role=viewer`,
    `cluster=${clusterId}&role=viewer&role=node`,
    `cluster=${clusterId}&room=${VALID_ROOM}&role=viewer`,
    `cluster=${clusterId}&enroll=${enrollGen.enrollId}&role=viewer`,
  ]) {
    const req = new Request(`https://signal.phx.page/__signal?${pollutedQuery}`, {
      method: "GET",
      headers: {
        Upgrade: "websocket",
        Origin: `https://${clusterId}.phx.direct`,
      },
    });
    const res = await handleWorkerFetch(req, h.env);
    assert.equal(res.status, 403, `Expected 403 for polluted query ${pollutedQuery}`);
  }

  // Single-tab room viewer on https://live.phx.page and host/enroll on https://phx.page remain intact
  const okLiveRoomViewer = await h.connect({
    roomId: VALID_ROOM,
    role: "viewer",
    origin: "https://live.phx.page",
  });
  assert.equal(okLiveRoomViewer.res.status, 101);

  const okProdRoomHost = await h.connect({
    roomId: VALID_ROOM,
    role: "host",
    origin: "https://phx.page",
  });
  assert.equal(okProdRoomHost.res.status, 101);

  const okProdEnroll = await h.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: clusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(okProdEnroll.res.status, 101);

  // Misconfigured non-empty CLUSTER_SUBDOMAIN_BASE_HOST fails closed for all cluster viewers
  const badCfgH = createHarness({ ...prodEnv, CLUSTER_SUBDOMAIN_BASE_HOST: "*.phx.direct" }, null, { startTime: T0 });
  for (const origin of [`https://${clusterId}.phx.direct`, "https://live.phx.page", "https://phx.page"]) {
    const badRes = await badCfgH.connect({ clusterId, role: "viewer", origin });
    assert.equal(badRes.res.status, 403);
  }

  // Staging without CLUSTER_SUBDOMAIN_BASE_HOST preserves ALLOWED_ORIGINS cluster viewer access
  const stagingH = createHarness({}, null, { startTime: T0 });
  const stagingViewer = await stagingH.connect({
    clusterId,
    role: "viewer",
    origin: "https://live-staging.phx.page",
  });
  assert.equal(stagingViewer.res.status, 101);

  // Static config check on wrangler.prod.jsonc vs staging wrangler.jsonc
  const prodWrangler = fs.readFileSync(path.join(__dirname, "..", "wrangler.prod.jsonc"), "utf8");
  const stagingWrangler = fs.readFileSync(path.join(__dirname, "..", "wrangler.jsonc"), "utf8");
  assert.ok(prodWrangler.includes('"CLUSTER_SUBDOMAIN_BASE_HOST": "phx.direct"'));
  assert.equal(stagingWrangler.includes("CLUSTER_SUBDOMAIN_BASE_HOST"), false);
});

test("signal-worker enforces KV and env abuse blocklists across cluster, room, and enroll without waking DOs", async () => {
  const T0 = 1_785_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const blockedClusterId = fx.root.clusterId;
  const okFx = makeTestClusterFixture(T0 + 1);
  const okClusterId = okFx.root.clusterId;
  const blockedRoomId = "room_suspended_123456";
  const okRoomId = "room_allowed_1234567";
  const enrollGen = generateEnrollmentSecret();
  const enrollPair = computeEnrollKnockPair(enrollGen.enrollSecret);

  const kvCalls = [];
  const kvMap = new Map([
    [`cluster:${blockedClusterId}`, JSON.stringify({ reason: "phishing" })],
    [`room:${blockedRoomId}`, JSON.stringify({ reason: "abuse" })],
  ]);
  const mockKv = {
    async get(key, opts) {
      kvCalls.push({ key, opts });
      return kvMap.has(key) ? kvMap.get(key) : null;
    },
  };

  const h = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
      ABUSE_BLOCKLIST: mockKv,
    },
    null,
    { startTime: T0 }
  );

  // 1. Blocked cluster rejects BOTH node and viewer with 403 before DO wake
  const blockedNode = await h.connect({
    clusterId: blockedClusterId,
    role: "node",
    origin: "https://phx.page",
  });
  assert.equal(blockedNode.res.status, 403);
  assert.equal(blockedNode.res.headers.get("Cache-Control"), "no-store");
  assert.equal(await blockedNode.res.text(), ABUSE_SUSPENDED_MESSAGE);

  const blockedViewer = await h.connect({
    clusterId: blockedClusterId,
    role: "viewer",
    origin: `https://${blockedClusterId}.phx.direct`,
  });
  assert.equal(blockedViewer.res.status, 403);
  assert.equal(await blockedViewer.res.text(), ABUSE_SUSPENDED_MESSAGE);

  // 2. Blocked room rejects BOTH host and viewer with 403 before DO wake
  const blockedHost = await h.connect({
    roomId: blockedRoomId,
    role: "host",
    origin: "https://phx.page",
  });
  assert.equal(blockedHost.res.status, 403);
  assert.equal(await blockedHost.res.text(), ABUSE_SUSPENDED_MESSAGE);

  const blockedRoomViewer = await h.connect({
    roomId: blockedRoomId,
    role: "viewer",
    origin: "https://live.phx.page",
  });
  assert.equal(blockedRoomViewer.res.status, 403);
  assert.equal(await blockedRoomViewer.res.text(), ABUSE_SUSPENDED_MESSAGE);

  // 3. Enroll requires valid clusterId query param (400 if missing/invalid) and blocks banned cluster pre-DO-wake (403)
  const enrollMissingClusterRes = await h.connect({
    enrollId: enrollGen.enrollId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(enrollMissingClusterRes.res.status, 400);

  const enrollInvalidClusterRes = await h.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: "NOT_VALID",
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(enrollInvalidClusterRes.res.status, 400);

  const enrollDupClusterReq = new Request(
    `https://signal.phx.page/__signal?enroll=${enrollGen.enrollId}&role=controller&clusterId=${okClusterId}&clusterId=${blockedClusterId}`,
    {
      method: "GET",
      headers: { Upgrade: "websocket", Origin: "https://phx.page" },
    }
  );
  const enrollDupClusterRes = await handleWorkerFetch(enrollDupClusterReq, h.env);
  assert.equal(enrollDupClusterRes.status, 400);

  const enrollBlockedQueryReq = new Request(
    `https://signal.phx.page/__signal?enroll=${enrollGen.enrollId}&role=controller&clusterId=${blockedClusterId}`,
    {
      method: "GET",
      headers: { Upgrade: "websocket", Origin: "https://phx.page" },
    }
  );
  const enrollBlockedQueryRes = await handleWorkerFetch(enrollBlockedQueryReq, h.env);
  assert.equal(enrollBlockedQueryRes.status, 403);
  assert.equal(await enrollBlockedQueryRes.text(), ABUSE_SUSPENDED_MESSAGE);

  assert.equal(h.routedRooms.length, 0, "Pre-upgrade abuse blocks and invalid enroll queries must never wake a Durable Object");
  assert.ok(kvCalls.some((c) => c.key === `cluster:${blockedClusterId}` && c.opts?.cacheTtl === 60));
  assert.ok(kvCalls.some((c) => c.key === `room:${blockedRoomId}` && c.opts?.cacheTtl === 60));

  // 4. Cryptographic clusterId binding rejects spoofing an unblocked clusterId with a banned key or bad signature
  const bannedKeyProof = signEnrollOpenProof(fx.rootSec, fx.rootPub, {
    enrollId: enrollGen.enrollId,
    enrollKnockHash: enrollPair.enrollKnockHash,
    clusterId: blockedClusterId,
  });
  const okKeyProof = signEnrollOpenProof(okFx.rootSec, okFx.rootPub, {
    enrollId: enrollGen.enrollId,
    enrollKnockHash: enrollPair.enrollKnockHash,
    clusterId: okClusterId,
  });
  assert.equal(
    verifyEnrollOpenProof(okKeyProof, {
      expectedEnrollId: enrollGen.enrollId,
      expectedEnrollKnockHash: enrollPair.enrollKnockHash,
      expectedClusterId: okClusterId,
    }).ok,
    true
  );

  // 4a. Spoofing unblocked clusterId while presenting banned cluster root key fails auth_failed + 1008
  const spoofBannedKey = await h.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: okClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(spoofBannedKey.res.status, 101);
  await h.send(spoofBannedKey.serverWs, {
    type: "enroll-open",
    enrollKnockHash: enrollPair.enrollKnockHash,
    clusterId: okClusterId,
    rootPubKeyB64: bannedKeyProof.rootPubKeyB64,
    enrollOpenSigB64: bannedKeyProof.enrollOpenSigB64,
  });
  assert.equal(spoofBannedKey.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(spoofBannedKey.serverWs.closeCode, 1008);

  // 4b. Unblocked clusterId with forged/invalid ML-DSA-87 signature fails auth_failed + 1008
  const badSigConn = await h.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: okClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(badSigConn.res.status, 101);
  await h.send(badSigConn.serverWs, {
    type: "enroll-open",
    enrollKnockHash: enrollPair.enrollKnockHash,
    clusterId: okClusterId,
    rootPubKeyB64: okKeyProof.rootPubKeyB64,
    enrollOpenSigB64: bannedKeyProof.enrollOpenSigB64,
  });
  assert.equal(badSigConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(badSigConn.serverWs.closeCode, 1008);

  // 4c. Missing rootPubKeyB64 or enrollOpenSigB64 fails auth_failed + 1008
  const missingSigConn = await h.connect({
    enrollId: enrollGen.enrollId,
    enrollClusterId: okClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(missingSigConn.res.status, 101);
  await h.send(missingSigConn.serverWs, {
    type: "enroll-open",
    enrollKnockHash: enrollPair.enrollKnockHash,
    clusterId: okClusterId,
  });
  assert.equal(missingSigConn.serverWs.sent.at(-1).code, "auth_failed");
  assert.equal(missingSigConn.serverWs.closeCode, 1008);

  // 4d. Cluster banned AFTER upgrade and BEFORE enroll-open is rejected with 4403
  const raceFx = makeTestClusterFixture(T0 + 2);
  const raceClusterId = raceFx.root.clusterId;
  const raceEnrollGen = generateEnrollmentSecret();
  const raceEnrollPair = computeEnrollKnockPair(raceEnrollGen.enrollSecret);
  const raceProof = signEnrollOpenProof(raceFx.rootSec, raceFx.rootPub, {
    enrollId: raceEnrollGen.enrollId,
    enrollKnockHash: raceEnrollPair.enrollKnockHash,
    clusterId: raceClusterId,
  });
  const hRace = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      ABUSE_BLOCKLIST: mockKv,
    },
    null,
    { startTime: T0 }
  );
  const raceCtrl = await hRace.connect({
    enrollId: raceEnrollGen.enrollId,
    enrollClusterId: raceClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(raceCtrl.res.status, 101);
  kvMap.set(`cluster:${raceClusterId}`, JSON.stringify({ reason: "banned-before-open" }));
  await hRace.send(raceCtrl.serverWs, {
    type: "enroll-open",
    enrollKnockHash: raceEnrollPair.enrollKnockHash,
    clusterId: raceClusterId,
    rootPubKeyB64: raceProof.rootPubKeyB64,
    enrollOpenSigB64: raceProof.enrollOpenSigB64,
  });
  assert.equal(raceCtrl.serverWs.sent.at(-1).code, "suspended");
  assert.equal(raceCtrl.serverWs.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);

  // 5. Cluster banned AFTER enroll-open is blocked on enroll-join and closes both peers (4403)
  const enrollGen2 = generateEnrollmentSecret();
  const enrollPair2 = computeEnrollKnockPair(enrollGen2.enrollSecret);
  const openProof2 = signEnrollOpenProof(okFx.rootSec, okFx.rootPub, {
    enrollId: enrollGen2.enrollId,
    enrollKnockHash: enrollPair2.enrollKnockHash,
    clusterId: okClusterId,
  });
  const h2 = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      ABUSE_BLOCKLIST: mockKv,
    },
    null,
    { startTime: T0 }
  );
  const ctrl2 = await h2.connect({
    enrollId: enrollGen2.enrollId,
    enrollClusterId: okClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(ctrl2.res.status, 101);
  await h2.send(ctrl2.serverWs, {
    type: "enroll-open",
    enrollKnockHash: enrollPair2.enrollKnockHash,
    clusterId: okClusterId,
    rootPubKeyB64: openProof2.rootPubKeyB64,
    enrollOpenSigB64: openProof2.enrollOpenSigB64,
  });
  assert.equal(ctrl2.serverWs.sent.at(-1).type, "enroll-ready");

  // Joiner upgrades before ban, then okClusterId is banned mid-enrollment before enroll-join
  const joiner2 = await h2.connect({
    enrollId: enrollGen2.enrollId,
    enrollClusterId: okClusterId,
    role: "joiner",
    origin: "https://phx.page",
  });
  assert.equal(joiner2.res.status, 101);
  kvMap.set(`cluster:${okClusterId}`, JSON.stringify({ reason: "mid-enroll-ban" }));
  await h2.send(joiner2.serverWs, {
    type: "enroll-join",
    enrollKnockToken: enrollPair2.enrollKnockToken,
    clusterId: okClusterId,
  });
  assert.equal(joiner2.serverWs.sent.at(-1).code, "suspended");
  assert.equal(joiner2.serverWs.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);
  assert.equal(ctrl2.serverWs.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);

  // 5b. DO hibernation + handleRoomAlarm rehydration preserves enrollState.clusterId for mid-enrollment ban checks
  const hibFx = makeTestClusterFixture(T0 + 3);
  const hibClusterId = hibFx.root.clusterId;
  const hibEnrollGen = generateEnrollmentSecret();
  const hibEnrollPair = computeEnrollKnockPair(hibEnrollGen.enrollSecret);
  const hibProof = signEnrollOpenProof(hibFx.rootSec, hibFx.rootPub, {
    enrollId: hibEnrollGen.enrollId,
    enrollKnockHash: hibEnrollPair.enrollKnockHash,
    clusterId: hibClusterId,
  });
  const hibStore = new Map();
  const hHib1 = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      ABUSE_BLOCKLIST: mockKv,
    },
    null,
    { startTime: T0, backingStore: hibStore }
  );
  const hibCtrl = await hHib1.connect({
    enrollId: hibEnrollGen.enrollId,
    enrollClusterId: hibClusterId,
    role: "controller",
    origin: "https://phx.page",
  });
  assert.equal(hibCtrl.res.status, 101);
  await hHib1.send(hibCtrl.serverWs, {
    type: "enroll-open",
    enrollKnockHash: hibEnrollPair.enrollKnockHash,
    clusterId: hibClusterId,
    rootPubKeyB64: hibProof.rootPubKeyB64,
    enrollOpenSigB64: hibProof.enrollOpenSigB64,
    ttlMs: 60_000,
  });
  assert.equal(hibCtrl.serverWs.sent.at(-1).type, "enroll-ready");
  const hibJoiner = await hHib1.connect({
    enrollId: hibEnrollGen.enrollId,
    enrollClusterId: hibClusterId,
    role: "joiner",
    origin: "https://phx.page",
  });
  assert.equal(hibJoiner.res.status, 101);

  // Cold DO wake after hibernation with same storage and reattached hibernated sockets
  const hHib2 = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      ABUSE_BLOCKLIST: mockKv,
    },
    null,
    { startTime: T0 + 2_000, backingStore: hibStore }
  );
  hHib2.ctx.acceptWebSocket(hibCtrl.serverWs, ["enroll", "controller"]);
  hHib2.ctx.acceptWebSocket(hibJoiner.serverWs, ["enroll", "pending:joiner"]);

  // Alarm fires before TTL expiry and rehydrates enrollStateCache from DO storage
  await hHib2.runAlarm();
  assert.equal(hibCtrl.serverWs.closed, false);
  assert.equal(hibJoiner.serverWs.closed, false);

  // Ban hibClusterId and send enroll-join on cold alarm-rehydrated DO
  kvMap.set(`cluster:${hibClusterId}`, JSON.stringify({ reason: "post-alarm-ban" }));
  await hHib2.send(hibJoiner.serverWs, {
    type: "enroll-join",
    enrollKnockToken: hibEnrollPair.enrollKnockToken,
    clusterId: hibClusterId,
  });
  assert.equal(hibJoiner.serverWs.sent.at(-1).code, "suspended");
  assert.equal(hibJoiner.serverWs.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);
  assert.equal(hibCtrl.serverWs.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);

  // 6. Env var fallback (zero KV) and transient KV fail-open check
  const envBlockH = createHarness(
    {
      BLOCKED_CLUSTER_IDS: blockedClusterId.toUpperCase(),
      BLOCKED_ROOM_IDS: blockedRoomId,
    },
    null,
    { startTime: T0 }
  );
  const envClusterRes = await envBlockH.connect({ clusterId: blockedClusterId, role: "node" });
  assert.equal(envClusterRes.res.status, 403);
  const envRoomRes = await envBlockH.connect({ roomId: blockedRoomId, role: "host" });
  assert.equal(envRoomRes.res.status, 403);

  const failingKv = {
    async get() {
      throw new Error("KV timeout");
    },
  };
  const failOpen = await isAbuseBlocked({ ABUSE_BLOCKLIST: failingKv }, "room", okRoomId);
  assert.equal(failOpen.blocked, false);
  assert.equal(failOpen.error, true);
  const failOpenH = createHarness({ ABUSE_BLOCKLIST: failingKv }, null, { startTime: T0 });
  const allowedRoom = await failOpenH.connect({ roomId: okRoomId, role: "host" });
  assert.equal(allowedRoom.res.status, 101);
});

test("POST /__admin/revoke enforces strict auth, origin block, size cap, spoof rejection, and kills live cluster and room sockets", async () => {
  const T0 = 1_785_100_000_000;
  const SECRET = "s".repeat(48);
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const roomId = "room_live_revoke_999999";

  // 1. Missing, non-string, short (<32), or internal-whitespace ADMIN_REVOKE_SECRET returns 404 Not Found
  for (const badSecret of [
    undefined,
    "",
    "short-secret-under-32-chars",
    " ".repeat(40),
    `${"a".repeat(20)} ${"b".repeat(20)}`,
    `${"a".repeat(20)}\t${"b".repeat(20)}`,
  ]) {
    const hUnconf = createHarness({ ADMIN_REVOKE_SECRET: badSecret }, null, { startTime: T0 });
    const res = await handleWorkerFetch(
      new Request("https://signal.phx.page/__admin/revoke", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${SECRET}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ kind: "room", id: roomId }),
      }),
      hUnconf.env
    );
    assert.equal(res.status, 404);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
  }

  // Trailing newline or surrounding whitespace on ADMIN_REVOKE_SECRET still authenticates Bearer token cleanly
  const hNewlineSecret = createHarness({ ADMIN_REVOKE_SECRET: ` ${SECRET}\n` }, null, { startTime: T0 });
  const nlRevokeRes = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ kind: "room", id: roomId }),
    }),
    hNewlineSecret.env
  );
  assert.equal(nlRevokeRes.status, 200);
  assert.deepEqual(await nlRevokeRes.json(), {
    ok: true,
    kind: "room",
    id: roomId,
    closedSockets: 0,
  });

  // 2. Active cluster with control node, web node, and viewer connected
  const hCluster = createHarness(
    {
      ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
      HOST_ALLOWED_ORIGINS: "https://phx.page",
      CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
      ADMIN_REVOKE_SECRET: SECRET,
    },
    null,
    { startTime: T0 }
  );

  // Client-supplied X-Internal-Revoke header is ALWAYS rejected with 403 on public routes
  for (const spoofReq of [
    new Request(`https://signal.phx.page/__signal?room=${roomId}&role=host`, {
      method: "GET",
      headers: { Upgrade: "websocket", Origin: "https://phx.page", "X-Internal-Revoke": "1" },
    }),
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: { Authorization: `Bearer ${SECRET}`, "X-Internal-Revoke": "1" },
      body: JSON.stringify({ kind: "room", id: roomId }),
    }),
    new Request("https://signal.phx.page/__internal/revoke", {
      method: "POST",
      headers: { "X-Internal-Revoke": "1" },
      body: JSON.stringify({ kind: "room", id: roomId }),
    }),
  ]) {
    const spoofRes = await handleWorkerFetch(spoofReq, hCluster.env);
    assert.equal(spoofRes.status, 403, `Spoofed X-Internal-Revoke must return 403 for ${spoofReq.url}`);
  }

  // Direct external /__internal/revoke without header returns 404
  const extInternalRes = await handleWorkerFetch(
    new Request("https://signal.phx.page/__internal/revoke", { method: "POST" }),
    hCluster.env
  );
  assert.equal(extInternalRes.status, 404);

  // Non-POST returns 405
  const getRevoke = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "GET",
      headers: { Authorization: `Bearer ${SECRET}` },
    }),
    hCluster.env
  );
  assert.equal(getRevoke.status, 405);
  assert.equal(getRevoke.headers.get("Allow"), "POST");

  // Browser Origin header returns 403 even with valid secret
  const browserRevoke = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: {
        Origin: "https://phx.page",
        Authorization: `Bearer ${SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ kind: "cluster", id: clusterId }),
    }),
    hCluster.env
  );
  assert.equal(browserRevoke.status, 403);

  // Missing or wrong Bearer token returns 401
  for (const authHeader of [null, "", "Basic abc", "Bearer wrong-token", `Bearer ${"x".repeat(48)}`]) {
    const headers = { "Content-Type": "application/json" };
    if (authHeader !== null) headers.Authorization = authHeader;
    const unauth = await handleWorkerFetch(
      new Request("https://signal.phx.page/__admin/revoke", {
        method: "POST",
        headers,
        body: JSON.stringify({ kind: "cluster", id: clusterId }),
      }),
      hCluster.env
    );
    assert.equal(unauth.status, 401);
  }

  // Oversized body (> 1024 bytes) returns 413
  const bigBody = JSON.stringify({ kind: "cluster", id: clusterId, reason: "a".repeat(ADMIN_REVOKE_MAX_BODY_BYTES + 10) });
  const tooBigRes = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SECRET}`,
        "Content-Type": "application/json",
      },
      body: bigBody,
    }),
    hCluster.env
  );
  assert.equal(tooBigRes.status, 413);

  // Invalid payloads return 400
  for (const badBody of [
    "{not-json",
    "[]",
    JSON.stringify({ kind: "enroll", id: "enr_123456789012" }),
    JSON.stringify({ kind: "cluster", id: "INVALID" }),
    JSON.stringify({ kind: "room", id: "short" }),
    JSON.stringify({ kind: "cluster", id: clusterId, extra: true }),
    JSON.stringify({ kind: "cluster", id: clusterId, reason: "bad\nline" }),
  ]) {
    const badRes = await handleWorkerFetch(
      new Request("https://signal.phx.page/__admin/revoke", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${SECRET}`,
          "Content-Type": "application/json",
        },
        body: badBody,
      }),
      hCluster.env
    );
    assert.equal(badRes.status, 400, `Expected 400 for body ${badBody}`);
  }

  // Connect live cluster nodes + viewer
  const ctrlNode = fx.createNode({ label: "ctrl-1", role: "control", variant: "blue" });
  const webNode = fx.createNode({ label: "web-1", role: "web", variant: "blue" });
  const ctrlConn = await authClusterNode(hCluster, clusterId, ctrlNode, {
    serveWeb: true,
    viewerKnockHash,
    origin: "https://phx.page",
  });
  const webConn = await authClusterNode(hCluster, clusterId, webNode, {
    serveWeb: true,
    origin: "https://phx.page",
  });
  const viewerConn = await hCluster.connect({
    clusterId,
    role: "viewer",
    origin: `https://${clusterId}.phx.direct`,
  });
  await hCluster.send(viewerConn.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(viewerConn.serverWs.sent.at(-1).type, "cluster-joined");
  assert.equal(await hCluster.ctx.storage.get("clusterViewerKnockHash"), viewerKnockHash);

  // Trigger instant revoke for cluster -> hits EXACT DO name `cluster:${clusterId}`
  const clusterRevokeRes = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ kind: "cluster", id: clusterId, reason: "Phishing takedown" }),
    }),
    hCluster.env
  );
  assert.equal(clusterRevokeRes.status, 200);
  assert.equal(clusterRevokeRes.headers.get("Cache-Control"), "no-store");
  assert.equal(hCluster.routedRooms.at(-1), `cluster:${clusterId}`);
  const clusterRevokeBody = await clusterRevokeRes.json();
  assert.deepEqual(clusterRevokeBody, {
    ok: true,
    kind: "cluster",
    id: clusterId,
    closedSockets: 3,
  });
  for (const ws of [ctrlConn.serverWs, webConn.serverWs, viewerConn.serverWs]) {
    assert.equal(ws.closed, true);
    assert.equal(ws.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);
    assert.equal(ws.closeReason, ABUSE_SUSPENDED_MESSAGE);
    assert.equal(ws.sent.at(-1).code, "suspended");
  }
  assert.equal(await hCluster.ctx.storage.get("clusterViewerKnockHash"), undefined);

  // 3. Active single-tab share room with host + 2 viewers -> hits EXACT DO name `${roomId}`
  const hRoom = createHarness({ ADMIN_REVOKE_SECRET: SECRET }, null, { startTime: T0 });
  const host = await hRoom.connect({ roomId, role: "host" });
  await hRoom.send(host.serverWs, { type: "host-open", roomId, hostToken: "a".repeat(64) });
  assert.equal(host.serverWs.sent.at(-1).type, "room-ready");
  assert.equal(hRoom.routedRooms.at(-1), roomId);

  const v1 = await hRoom.connect({ roomId, role: "viewer", origin: "https://live-staging.phx.page" });
  await hRoom.send(v1.serverWs, { type: "viewer-join", roomId });
  const v2 = await hRoom.connect({ roomId, role: "viewer", origin: "https://live-staging.phx.page" });
  await hRoom.send(v2.serverWs, { type: "viewer-join", roomId });

  const roomRevokeRes = await handleWorkerFetch(
    new Request("https://signal.phx.page/__admin/revoke", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SECRET}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ kind: "room", id: roomId, reason: "Abuse report" }),
    }),
    hRoom.env
  );
  assert.equal(roomRevokeRes.status, 200);
  assert.equal(hRoom.routedRooms.at(-1), roomId);
  assert.deepEqual(await roomRevokeRes.json(), {
    ok: true,
    kind: "room",
    id: roomId,
    closedSockets: 3,
  });
  for (const ws of [host.serverWs, v1.serverWs, v2.serverWs]) {
    assert.equal(ws.closed, true);
    assert.equal(ws.closeCode, ABUSE_SUSPENDED_CLOSE_CODE);
    assert.equal(ws.closeReason, ABUSE_SUSPENDED_MESSAGE);
  }
  assert.equal(await hRoom.ctx.storage.get("hostAuthHash"), undefined);
});

test("Stage 1 cluster admitted gate, TURN-on-offer post-await guard, reattach control-only, and compact attachment", async () => {
  const T0 = 1_781_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  let turnCalls = 0;
  const mockTurnFetch = async () => {
    turnCalls += 1;
    return new Response(
      JSON.stringify({
        iceServers: {
          urls: ["turn:turn.cloudflare.com:3478?transport=udp"],
          username: `u-cluster-${turnCalls}`,
          credential: `c-cluster-${turnCalls}`,
        },
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const h = createHarness(
    { TURN_TOKEN_ID: "tok_cluster", TURN_API_TOKEN: "sec_cluster" },
    mockTurnFetch,
    { startTime: T0 }
  );
  const webNode = fx.createNode({ label: "web-1", role: "web", variant: "blue" });
  const ctrlNode = fx.createNode({ label: "ctrl-1", role: "control", variant: "blue" });
  await authClusterNode(h, clusterId, ctrlNode, { serveWeb: false, viewerKnockHash });
  const webConn = await authClusterNode(h, clusterId, webNode, { serveWeb: true });
  assert.equal(turnCalls, 1, "Node auth warms room TURN cache");

  // 1. Fresh viewer join omits TURN creds, sets admitted=false, and keeps attachment compact (< 1 KiB)
  const v1 = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(v1.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "11".repeat(32) });
  const v1Joined = v1.serverWs.sent.at(-1);
  assert.equal(v1Joined.type, "cluster-joined");
  assert.deepEqual(v1Joined.iceServers, DEFAULT_ICE_SERVERS);
  const v1Att = v1.serverWs.deserializeAttachment();
  assert.equal(v1Att.admitted, false);
  assert.ok(JSON.stringify(v1Att).length < 1024, "Viewer DO attachment must stay well below 2 KiB limit");

  // Pre-admission viewer signals are rejected with awaiting_approval
  const webSentBefore = webConn.serverWs.sent.length;
  await h.send(v1.serverWs, {
    type: "signal",
    target: webNode.nodeId,
    payload: { type: "candidate", candidate: { candidate: "cand-early" } },
  });
  assert.equal(v1.serverWs.sent.at(-1).code, "awaiting_approval");
  assert.equal(webConn.serverWs.sent.length, webSentBefore);

  // 2. Host offer sets admitted=true and delivers TURN iceServers on offer
  await h.send(webConn.serverWs, {
    type: "signal",
    target: v1Joined.peerId,
    payload: { type: "offer", sdp: "v=0-admit-offer" },
  });
  const offerMsg = v1.serverWs.sent.at(-1);
  assert.equal(offerMsg.type, "signal");
  assert.equal(offerMsg.from, webNode.nodeId);
  assert.equal(offerMsg.payload.type, "offer");
  assert.ok(Array.isArray(offerMsg.iceServers) && offerMsg.iceServers.length > DEFAULT_ICE_SERVERS.length);
  assert.equal(v1.serverWs.deserializeAttachment().admitted, true);

  // Post-admission viewer signal succeeds
  await h.send(v1.serverWs, {
    type: "signal",
    target: webNode.nodeId,
    payload: { type: "answer", sdp: "v=0-admit-answer" },
  });
  assert.deepEqual(webConn.serverWs.sent.at(-1), {
    type: "signal",
    from: v1Joined.peerId,
    payload: { type: "answer", sdp: "v=0-admit-answer" },
  });

  // 3. Reattached viewer socket is control-only (admitted=false) and cannot inject signaling
  const vReattach = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vReattach.serverWs, {
    type: "cluster-viewer-join",
    knockToken,
    reattach: true,
    currentTargetNodeId: webNode.nodeId,
  });
  assert.equal(vReattach.serverWs.sent.at(-1).type, "cluster-reattached");
  assert.equal(vReattach.serverWs.deserializeAttachment().admitted, false);
  const webSentBeforeReattachSig = webConn.serverWs.sent.length;
  await h.send(vReattach.serverWs, {
    type: "signal",
    target: webNode.nodeId,
    payload: { type: "answer", sdp: "v=0-reattach-spoof" },
  });
  assert.equal(vReattach.serverWs.sent.at(-1).code, "awaiting_approval");
  assert.equal(webConn.serverWs.sent.length, webSentBeforeReattachSig);

  // 4. Post-await race guard when node drops while TURN fetch is in flight during offer
  let resolveDeferredTurn;
  const deferredTurnPromise = new Promise((resolve) => {
    resolveDeferredTurn = resolve;
  });
  let resolveTurnFetchStarted;
  const turnFetchStarted = new Promise((resolve) => {
    resolveTurnFetchStarted = resolve;
  });
  // Auth node first, then expire cached TURN TTL so offer triggers a fresh deferred fetch
  const hRaceWarm = createHarness(
    { TURN_TOKEN_ID: "tok_race", TURN_API_TOKEN: "sec_race" },
    async () => {
      if (hRaceWarm.getNow() > T0) {
        resolveTurnFetchStarted();
        await deferredTurnPromise;
      }
      return new Response(
        JSON.stringify({
          iceServers: {
            urls: ["turn:turn.cloudflare.com:3478?transport=udp"],
            username: "u-race",
            credential: "c-race",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
    { startTime: T0 }
  );
  const raceNode = fx.createNode({ label: "race-web", role: "control", variant: "blue", ttlMs: 3_600_000 });
  const raceConn = await authClusterNode(hRaceWarm, clusterId, raceNode, {
    serveWeb: true,
    viewerKnockHash,
  });
  // Expire cached TURN TTL (15m) so offer hits deferred fetch
  hRaceWarm.advanceTime(16 * 60 * 1000);
  const vRace = await hRaceWarm.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await hRaceWarm.send(vRace.serverWs, { type: "cluster-viewer-join", knockToken });
  const vRaceJoined = vRace.serverWs.sent.at(-1);
  assert.equal(vRaceJoined.type, "cluster-joined");

  const offerInFlight = hRaceWarm.send(raceConn.serverWs, {
    type: "signal",
    target: vRaceJoined.peerId,
    payload: { type: "offer", sdp: "v=0-race-offer" },
  });
  await turnFetchStarted;
  // admitted is marked synchronously BEFORE awaiting TURN fetch
  assert.equal(vRace.serverWs.deserializeAttachment().admitted, true);
  // Node disconnects before TURN fetch resolves
  hRaceWarm.disconnect(raceConn.serverWs);
  resolveDeferredTurn();
  await offerInFlight;
  assert.equal(
    vRace.serverWs.sent.some((m) => m.type === "signal" && m.payload?.type === "offer"),
    false,
    "Stale offer with TURN credentials must not be sent after node closed during await"
  );
});

test("Stage 1 approval-denied allowlisted reasons, cluster-node-stop, host-offline reasons, and node-signal-lost reconnect", async () => {
  const T0 = 1_782_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const h = createHarness({}, null, { startTime: T0 });

  const ctrl = fx.createNode({ label: "ctrl", role: "control", variant: "blue" });
  const web1 = fx.createNode({ label: "web-1", role: "web", variant: "blue" });
  const ctrlConn = await authClusterNode(h, clusterId, ctrl, { serveWeb: false, viewerKnockHash });

  // 1. Zero healthy web nodes emits host-offline with reason "no-nodes"
  const vNoNodes = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vNoNodes.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.deepEqual(vNoNodes.serverWs.sent.at(-1), {
    type: "host-offline",
    clusterId,
    reason: "no-nodes",
  });
  assert.equal(vNoNodes.serverWs.closeCode, 1000);

  // 2. Allowlisted approval-denied reasons (declined, timeout, capacity, reroute) pass while arbitrary reasons strip
  const web1Conn = await authClusterNode(h, clusterId, web1, { serveWeb: true });
  for (const [inputReason, expectedReason] of [
    ["declined", "declined"],
    ["timeout", "timeout"],
    ["capacity", "capacity"],
    ["reroute", "reroute"],
    ["arbitrary-spoof", undefined],
  ]) {
    const v = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
    await h.send(v.serverWs, { type: "cluster-viewer-join", knockToken });
    const joined = v.serverWs.sent.at(-1);
    await h.send(web1Conn.serverWs, {
      type: "signal",
      target: joined.peerId,
      payload: { type: "approval-denied", reason: inputReason, extra: "drop" },
    });
    const delivered = v.serverWs.sent.at(-1);
    assert.equal(delivered.type, "signal");
    assert.equal(delivered.from, web1.nodeId);
    assert.deepEqual(
      delivered.payload,
      expectedReason ? { type: "approval-denied", reason: expectedReason } : { type: "approval-denied" }
    );
    assert.equal(v.serverWs.closed, true);
  }

  // 3. Capacity overflow emits host-offline with reason "capacity"
  const capViewers = [];
  for (let i = 0; i < MAX_VIEWERS_PER_NODE; i++) {
    const vc = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
    await h.send(vc.serverWs, { type: "cluster-viewer-join", knockToken });
    assert.equal(vc.serverWs.sent.at(-1).type, "cluster-joined");
    capViewers.push(vc);
  }
  const vCap = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vCap.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.deepEqual(vCap.serverWs.sent.at(-1), {
    type: "host-offline",
    clusterId,
    reason: "capacity",
  });
  assert.equal(vCap.serverWs.closeCode, 1000);

  // Viewer trying cluster-node-stop is rejected as unauthorized
  await h.send(capViewers[0].serverWs, { type: "cluster-node-stop" });
  assert.equal(capViewers[0].serverWs.sent.at(-1).code, "unauthorized");

  for (const vc of capViewers) {
    h.disconnect(vc.serverWs);
  }

  // 4. cluster-node-stop notifies pending viewer with host-stopped, broadcasts topology ONCE, and is idempotent
  const vPending = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vPending.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(vPending.serverWs.sent.at(-1).type, "cluster-joined");

  const ctrlTopoBeforeStop = ctrlConn.serverWs.sent.filter((m) => m.type === "cluster-topology").length;
  await h.send(web1Conn.serverWs, { type: "cluster-node-stop" });
  assert.equal(web1Conn.serverWs.closed, true);
  assert.equal(web1Conn.serverWs.closeCode, 1000);
  assert.deepEqual(vPending.serverWs.sent.at(-1), {
    type: "cluster-host-failover",
    clusterId,
    failedNodeId: web1.nodeId,
    reason: "host-stopped",
    remainingWebNodes: 0,
  });
  assert.equal(vPending.serverWs.closed, true);
  const ctrlToposAfterStop = ctrlConn.serverWs.sent.filter((m) => m.type === "cluster-topology");
  assert.equal(ctrlToposAfterStop.length, ctrlTopoBeforeStop + 1, "cluster-node-stop must broadcast topology once");
  assert.equal(ctrlToposAfterStop.at(-1).nodes.some((n) => n.nodeId === web1.nodeId), false);

  // Subsequent handleRoomClose on stopped socket is idempotent (zero extra topology broadcast)
  h.disconnect(web1Conn.serverWs);
  assert.equal(
    ctrlConn.serverWs.sent.filter((m) => m.type === "cluster-topology").length,
    ctrlTopoBeforeStop + 1
  );

  // 5. Control-plane rate limit applies to cluster-node-stop
  const webRate = fx.createNode({ label: "web-rate", role: "control", variant: "green" });
  const rateConn = await authClusterNode(h, clusterId, webRate, { serveWeb: true });
  for (let i = 1; i <= 10; i++) {
    const pol = signRoutingPolicy(fx.rootSec, fx.rootPub, {
      policyEpoch: i,
      mode: "blue-green",
      activeVariant: i % 2 === 0 ? "blue" : "green",
      updatedAt: T0 + i,
    });
    await h.send(rateConn.serverWs, { type: "cluster-policy-update", routingPolicy: pol });
  }
  await h.send(rateConn.serverWs, { type: "cluster-node-stop" });
  assert.equal(rateConn.serverWs.sent.at(-1).code, "rate_limited");
  assert.equal(rateConn.serverWs.closeCode, 1008);

  // 6. Unexpected drop keeps admitted viewer WS open with node-signal-lost while hard-closing unadmitted viewers
  const webBlip = fx.createNode({ label: "web-blip", role: "web", variant: "blue" });
  const blipConn1 = await authClusterNode(h, clusterId, webBlip, { serveWeb: true });
  const vStay = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vStay.serverWs, { type: "cluster-viewer-join", knockToken });
  const vStayJoined = vStay.serverWs.sent.at(-1);
  assert.equal(vStayJoined.targetNodeId, webBlip.nodeId);
  await h.send(blipConn1.serverWs, {
    type: "signal",
    target: vStayJoined.peerId,
    payload: { type: "offer", sdp: "v=0-admit-stay" },
  });
  assert.equal(vStay.serverWs.deserializeAttachment().admitted, true);

  const vUnadmitted = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vUnadmitted.serverWs, { type: "cluster-viewer-join", knockToken });
  assert.equal(vUnadmitted.serverWs.deserializeAttachment().admitted, false);

  h.disconnect(blipConn1.serverWs);
  assert.equal(vStay.serverWs.sent.at(-1).reason, "node-signal-lost");
  assert.equal(vStay.serverWs.closed, false, "Admitted viewer WS must stay open on unexpected node drop");
  assert.equal(vUnadmitted.serverWs.sent.at(-1).reason, "node-signal-lost");
  assert.equal(vUnadmitted.serverWs.closed, true, "Unadmitted viewer WS must hard-close on unexpected node drop");
  const unadmAtt = vUnadmitted.serverWs.deserializeAttachment();
  assert.equal(unadmAtt.closed, true);
  assert.equal(unadmAtt.role, null);
  assert.equal(unadmAtt.peerId, null);
  assert.equal(unadmAtt.targetNodeId, null);

  await authClusterNode(h, clusterId, webBlip, { serveWeb: true });
  const reconTopo = ctrlConn.serverWs.sent.at(-1);
  assert.equal(reconTopo.type, "cluster-topology");
  assert.equal(
    reconTopo.nodes.find((n) => n.nodeId === webBlip.nodeId).viewerCount,
    1,
    "Only admitted viewer must remain counted after unadmitted viewer eviction"
  );
});

test("Audit remediation in-band cluster-node-cert-update refreshes DO cert with zero viewer eviction and ephemeral idle cleanup", async () => {
  const T0 = 1_783_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  // Part A checks in-band cluster-node-cert-update
  const h = createHarness({}, null, { startTime: T0 });
  const ctrl = fx.createNode({ label: "ctrl-1", role: "control", variant: "blue", ttlMs: 60_000 });
  const ctrlConn = await authClusterNode(h, clusterId, ctrl, { serveWeb: true, viewerKnockHash });

  const vLive = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vLive.serverWs, { type: "cluster-viewer-join", knockToken });
  const vJoined = vLive.serverWs.sent.at(-1);
  await h.send(ctrlConn.serverWs, {
    type: "signal",
    target: vJoined.peerId,
    payload: { type: "offer", sdp: "v=0-live-offer" },
  });
  const viewerMsgsBeforeCertUpdate = vLive.serverWs.sent.length;

  // Viewer cannot invoke cluster-node-cert-update
  await h.send(vLive.serverWs, { type: "cluster-node-cert-update", nodeCert: ctrl.cert });
  assert.equal(vLive.serverWs.sent.at(-1).code, "unauthorized");

  // Reject cert belonging to a different nodeId or role
  const otherNode = fx.createNode({ label: "web-other", role: "web", variant: "green", ttlMs: 120_000 });
  await h.send(ctrlConn.serverWs, { type: "cluster-node-cert-update", nodeCert: otherNode.cert });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "cert_update_rejected");

  // Sign refreshed cert for the SAME nodeId & role with extended expiry
  const extendedExpiresAt = T0 + 600_000;
  const refreshedCert = signNodeCertificate(fx.rootSec, fx.rootPub, {
    clusterId,
    nodePubKeyBytes: ctrl.pub,
    label: "ctrl-1",
    role: "control",
    variant: "blue",
    meshIp: "10.42.0.1",
    allowedPorts: [4000, 5432],
    issuedAt: T0 + 10_000,
    notBefore: T0,
    expiresAt: extendedExpiresAt,
    revocationEpoch: 1,
  });

  h.advanceTime(15_000);
  await h.send(ctrlConn.serverWs, {
    type: "cluster-node-cert-update",
    nodeCert: refreshedCert,
  });
  const updatedReply = ctrlConn.serverWs.sent.at(-1);
  assert.equal(updatedReply.type, "cluster-node-cert-updated");
  assert.equal(updatedReply.expiresAt, extendedExpiresAt);
  assert.equal(ctrlConn.serverWs.deserializeAttachment().certExpiresAt, extendedExpiresAt);
  // Zero viewer eviction or failover frames emitted during in-band cert refresh
  assert.equal(vLive.serverWs.closed, false);
  assert.equal(
    vLive.serverWs.sent.slice(viewerMsgsBeforeCertUpdate).some((m) => m.type === "cluster-host-failover"),
    false,
    "In-band cert update must emit zero failover frames to live viewers"
  );

  // Advancing past original 60s expiry keeps node alive because DO attachment updated to 600s
  h.advanceTime(100_000);
  await handleRoomAlarm(h.ctx, h.getNow());
  assert.equal(ctrlConn.serverWs.closed, false, "Node with refreshed cert must survive past old expiry");
  assert.equal(vLive.serverWs.closed, false);

  // Reject backward expiry downgrade
  await h.send(ctrlConn.serverWs, { type: "cluster-node-cert-update", nodeCert: ctrl.cert });
  assert.equal(ctrlConn.serverWs.sent.at(-1).code, "cert_update_rejected");

  // Part B checks ephemeral DO idle cleanup alarm (wipes on 0 sockets, cleared if promoted to permanent)
  const hEph = createHarness({ EPHEMERAL_IDLE_CLEANUP_MS: "5000" }, null, { startTime: T0 });
  const fxEph = makeTestClusterFixture(T0);
  const cidEph = fxEph.root.clusterId;
  const ephKnock = computeClusterKnockPair(cidEph, fxEph.root.viewerKey).viewerKnockHash;
  const ephCtrl = fxEph.createNode({ label: "eph-1", role: "control", variant: "blue", ttlMs: 300_000 });
  const ephPolicy = signRoutingPolicy(fxEph.rootSec, fxEph.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    updatedAt: T0,
  });
  const ephConn = await authClusterNode(hEph, cidEph, ephCtrl, {
    serveWeb: true,
    ephemeral: true,
    viewerKnockHash: ephKnock,
    routingPolicy: ephPolicy,
  });
  assert.equal(await hEph.ctx.storage.get("clusterEphemeral"), true);
  assert.ok(await hEph.ctx.storage.get("clusterRoutingPolicy"));
  assert.ok(await hEph.ctx.storage.get("clusterViewerKnockHash"));

  // Node stops -> zero active sockets -> idle cleanup alarm scheduled at T0 + 5000
  await hEph.send(ephConn.serverWs, { type: "cluster-node-stop" });
  const scheduledIdleAt = await hEph.ctx.storage.get("clusterEphemeralIdleAt");
  assert.equal(scheduledIdleAt, T0 + 5000);

  // Alarm before deadline preserves ephemeral state
  hEph.advanceTime(2000);
  await handleRoomAlarm(hEph.ctx, hEph.getNow());
  assert.ok(await hEph.ctx.storage.get("clusterRoutingPolicy"));

  // Alarm at deadline with 0 sockets wipes all ephemeral cluster fields
  hEph.advanceTime(4000);
  await handleRoomAlarm(hEph.ctx, hEph.getNow());
  assert.equal(await hEph.ctx.storage.get("clusterRoutingPolicy"), undefined);
  assert.equal(await hEph.ctx.storage.get("clusterViewerKeyPolicy"), undefined);
  assert.equal(await hEph.ctx.storage.get("clusterViewerKnockHash"), undefined);
  assert.equal(await hEph.ctx.storage.get("clusterRevocationList"), undefined);
  assert.equal(await hEph.ctx.storage.get("clusterEphemeral"), undefined);
  assert.equal(await hEph.ctx.storage.get("clusterEphemeralIdleAt"), undefined);

  // Part C checks promoted permanent cluster clears clusterEphemeral and survives idle alarms
  const hProm = createHarness({ EPHEMERAL_IDLE_CLEANUP_MS: "5000" }, null, { startTime: T0 });
  const fxProm = makeTestClusterFixture(T0);
  const cidProm = fxProm.root.clusterId;
  const promKnock = computeClusterKnockPair(cidProm, fxProm.root.viewerKey).viewerKnockHash;
  const promCtrl = fxProm.createNode({ label: "prom-1", role: "control", variant: "blue", ttlMs: 300_000 });
  const promPolicy = signRoutingPolicy(fxProm.rootSec, fxProm.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    updatedAt: T0,
  });
  const promConn = await authClusterNode(hProm, cidProm, promCtrl, {
    serveWeb: true,
    ephemeral: true,
    viewerKnockHash: promKnock,
    routingPolicy: promPolicy,
  });
  assert.equal(await hProm.ctx.storage.get("clusterEphemeral"), true);

  // Promote in-place via cluster-node-state { ephemeral false }
  await hProm.send(promConn.serverWs, { type: "cluster-node-state", ephemeral: false, serveWeb: true });
  assert.equal(await hProm.ctx.storage.get("clusterEphemeral"), false);
  await hProm.send(promConn.serverWs, { type: "cluster-node-stop" });
  hProm.advanceTime(60_000);
  await handleRoomAlarm(hProm.ctx, hProm.getNow());
  assert.ok(
    await hProm.ctx.storage.get("clusterRoutingPolicy"),
    "Promoted permanent cluster fields must never be wiped by idle cleanup alarm"
  );
  assert.equal(await hProm.ctx.storage.get("clusterViewerKnockHash"), promKnock);
});

test("Blue/Green policy switch sends cluster-update-available to stale-pool viewers without disconnecting them", async () => {
  const T0 = 1_750_000_000_000;
  const h = createHarness({}, null, { startTime: T0 });
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const { knockToken, viewerKnockHash } = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const blueCtrl = fx.createNode({ label: "node-1", role: "control", variant: "blue", ttlMs: 300_000 });
  const greenWeb = fx.createNode({ label: "node-2", role: "web", variant: "green", ttlMs: 300_000 });
  const pol1 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    weights: { blue: 100, green: 0 },
    updatedAt: T0,
  });

  const blueConn = await authClusterNode(h, clusterId, blueCtrl, {
    serveWeb: true,
    viewerKnockHash,
    routingPolicy: pol1,
  });
  const greenConn = await authClusterNode(h, clusterId, greenWeb, { serveWeb: true });

  // Viewer 1 joins Blue (admitted), Viewer 2 joins Green via ?variant=green (admitted)
  const vBlue = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vBlue.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "a".repeat(64) });
  const vBluePeerId = vBlue.serverWs.sent.find((m) => m.type === "cluster-joined").peerId;
  await h.send(blueConn.serverWs, { type: "signal", target: vBluePeerId, payload: { type: "offer", sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" } });

  const vGreen = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vGreen.serverWs, { type: "cluster-viewer-join", knockToken, viewerSeedHex: "b".repeat(64), requestedVariant: "green" });
  const vGreenPeerId = vGreen.serverWs.sent.find((m) => m.type === "cluster-joined").peerId;
  await h.send(greenConn.serverWs, { type: "signal", target: vGreenPeerId, payload: { type: "offer", sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" } });

  // Switch Blue -> Green
  const pol2 = signRoutingPolicy(fx.rootSec, fx.rootPub, {
    policyEpoch: 2,
    mode: "blue-green",
    activeVariant: "green",
    weights: { blue: 0, green: 100 },
    updatedAt: T0 + 1000,
  });
  await h.send(blueConn.serverWs, { type: "cluster-policy-update", routingPolicy: pol2 });

  // Viewer on Blue receives cluster-update-available and stays open (zero forced disconnect)
  assert.equal(vBlue.serverWs.closed, false, "Policy switch must NOT force-disconnect Blue viewer");
  const updateMsg = vBlue.serverWs.sent.find((m) => m.type === "cluster-update-available");
  assert.ok(updateMsg, "Blue viewer must receive cluster-update-available on Green switch");
  assert.equal(updateMsg.policyEpoch, 2);

  // Viewer already on Green does NOT receive spurious update notice
  assert.equal(
    vGreen.serverWs.sent.some((m) => m.type === "cluster-update-available"),
    false,
    "Viewer already on Green must not receive update notice"
  );
});

test("3-tier viewerKeyPolicy accessMode enforces keyless open/approval joins and strict secret knock proof", async () => {
  const T0 = 1_785_000_000_000;
  const h = createHarness({}, null, { startTime: T0 });
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const kp1 = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const ctrl = fx.createNode({ label: "node-1", role: "control", variant: "blue", ttlMs: 300_000 });
  const web2 = fx.createNode({ label: "node-2", role: "web", variant: "blue", ttlMs: 300_000 });

  // Epoch 1 starts in open (Public) mode -> keyless viewer joins and reattaches cleanly
  const vkpOpen1 = signViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 1,
    viewerKnockHash: kp1.viewerKnockHash,
    accessMode: "open",
    updatedAt: T0,
  });
  const ctrlConn = await authClusterNode(h, clusterId, ctrl, {
    serveWeb: true,
    viewerKeyPolicy: vkpOpen1,
    viewerKeyEpoch: 1,
  });
  await authClusterNode(h, clusterId, web2, {
    serveWeb: true,
    viewerKeyEpoch: 1,
  });

  const vKeyless = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vKeyless.serverWs, { type: "cluster-viewer-join", viewerSeedHex: "11".repeat(32) });
  const vKeylessJoined = vKeyless.serverWs.sent.at(-1);
  assert.equal(vKeylessJoined.type, "cluster-joined", "Public mode must admit keyless viewer join");

  const vReattach = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vReattach.serverWs, {
    type: "cluster-viewer-join",
    reattach: true,
    currentTargetNodeId: ctrl.nodeId,
    viewerSeedHex: "12".repeat(32),
  });
  assert.equal(vReattach.serverWs.sent.at(-1).type, "cluster-reattached", "Public mode must allow keyless reattach");

  // Epoch 2 switches open -> approval (same key hash) -> keeps live viewers and keeps both nodes routable
  const vkpApproval2 = signViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 2,
    viewerKnockHash: kp1.viewerKnockHash,
    accessMode: "approval",
    updatedAt: T0 + 100,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKeyPolicy: vkpApproval2 });
  assert.equal(vKeyless.serverWs.closed, false, "Switching open -> approval must not kick connected viewers");

  const vApprovalKeyless = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vApprovalKeyless.serverWs, { type: "cluster-viewer-join", viewerSeedHex: "22".repeat(32) });
  assert.equal(vApprovalKeyless.serverWs.sent.at(-1).type, "cluster-joined", "Ask to join mode must allow keyless knock");

  // Epoch 3 tightens approval -> secret (same key hash) -> kicks keyless viewers with secret_required
  const vkpSecret3 = signViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 3,
    viewerKnockHash: kp1.viewerKnockHash,
    accessMode: "secret",
    updatedAt: T0 + 200,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKeyPolicy: vkpSecret3 });
  assert.equal(vKeyless.serverWs.closed, true);
  assert.equal(vKeyless.serverWs.closeCode, 1008);
  assert.equal(vKeyless.serverWs.sent.at(-1).code, "secret_required");
  assert.equal(vApprovalKeyless.serverWs.closed, true);
  assert.equal(vApprovalKeyless.serverWs.sent.at(-1).code, "secret_required");

  // New keyless viewer in secret mode is rejected immediately with secret_required + 1008
  const vNoKey = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vNoKey.serverWs, { type: "cluster-viewer-join", viewerSeedHex: "33".repeat(32) });
  assert.equal(vNoKey.serverWs.sent.at(-1).code, "secret_required");
  assert.equal(vNoKey.serverWs.closeCode, 1008);

  // Viewer with valid knockToken succeeds in secret mode
  const vWithKey = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vWithKey.serverWs, {
    type: "cluster-viewer-join",
    knockToken: kp1.knockToken,
    viewerSeedHex: "44".repeat(32),
  });
  assert.equal(vWithKey.serverWs.sent.at(-1).type, "cluster-joined");

  // Epoch 4 relaxes secret -> open (same key hash) -> preserves existing viewer and allows keyless join again
  const vkpOpen4 = signViewerKeyPolicy(fx.rootSec, fx.rootPub, {
    clusterId,
    keyEpoch: 4,
    viewerKnockHash: kp1.viewerKnockHash,
    accessMode: "open",
    updatedAt: T0 + 300,
  });
  await h.send(ctrlConn.serverWs, { type: "cluster-viewer-knock-update", viewerKeyPolicy: vkpOpen4 });
  assert.equal(vWithKey.serverWs.closed, false, "Relaxing secret -> open must keep live viewer connected");

  const vKeylessAgain = await h.connect({ clusterId, role: "viewer", origin: "https://live-staging.phx.page" });
  await h.send(vKeylessAgain.serverWs, { type: "cluster-viewer-join", viewerSeedHex: "55".repeat(32) });
  assert.equal(vKeylessAgain.serverWs.sent.at(-1).type, "cluster-joined");
});

test("Database HA dbCharter and DO atomic CAS lease grant table, handoff, sync-set, lineage, alarm, and rate bucket", async () => {
  const T0 = 1_786_000_000_000;
  const h = createHarness({}, null, { startTime: T0 });
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const kp1 = computeClusterKnockPair(clusterId, fx.root.viewerKey);

  const ctrl = fx.createNode({ label: "node-1", role: "control", variant: "blue", ttlMs: 600_000 });
  const db2 = fx.createNode({ label: "db-2", role: "db", variant: "blue", ttlMs: 600_000 });
  const web3 = fx.createNode({ label: "web-3", role: "web", variant: "blue", ttlMs: 600_000 });
  const worker4 = fx.createNode({ label: "worker-4", role: "worker", variant: "blue", ttlMs: 600_000 });

  const ctrlConn = await authClusterNode(h, clusterId, ctrl, { serveWeb: true, viewerKnockHash: kp1.viewerKnockHash, ephemeral: true, haProtoVersion: 1 });
  const db2Conn = await authClusterNode(h, clusterId, db2, { serveWeb: false, haProtoVersion: 1 });
  const web3Conn = await authClusterNode(h, clusterId, web3, { serveWeb: true, haProtoVersion: 1 });
  const workerConn = await authClusterNode(h, clusterId, worker4, { serveWeb: false, haProtoVersion: 1 });

  // 1. Control signs dbCharter epoch 1 (replicated_ha) with bootstrap lineage -> disables clusterEphemeral!
  const charter1 = signDbCharter(fx.rootSec, fx.rootPub, {
    clusterId,
    charterEpoch: 1,
    mode: "replicated_ha",
    engine: "postgres",
    dbName: "demo_dev",
    eligibleRoles: ["control", "db", "web"],
    syncPolicy: "async",
    leaseTtlMs: 20_000,
    updatedAt: T0,
  });

  // Non-control cannot submit dbCharter
  await h.send(db2Conn.serverWs, { type: "cluster-db-charter-update", reqId: "r0", dbCharter: charter1 });
  assert.equal(db2Conn.serverWs.sent.at(-1).code, "forbidden");

  await h.send(ctrlConn.serverWs, {
    type: "cluster-db-charter-update",
    reqId: "r1",
    dbCharter: charter1,
    initialLease: { systemId: "7451829301928374651", timeline: 1, flushLsn: "0/2000100" },
  });
  const chOk = ctrlConn.serverWs.sent.find((m) => m.type === "cluster-db-charter-ok" && m.reqId === "r1");
  assert.ok(chOk);
  assert.equal(chOk.lease.dbEpoch, 1);
  assert.equal(chOk.lease.primaryNodeId, ctrl.nodeId);
  assert.equal(chOk.lease.leaseExpiresAt, T0 + 20_000);
  assert.equal(await h.ctx.storage.get("clusterEphemeral"), false, "HA mode must disable ephemeral idle wipe");

  // Outdated node without haProtoVersion >= 1 is rejected at auth with upgrade_required
  const oldNode = fx.createNode({ label: "old-web", role: "web", variant: "blue", ttlMs: 600_000 });
  const oldConn = await h.connect({ clusterId, role: "node", origin: "https://staging.phx.page" });
  const oldChal = oldConn.serverWs.sent.at(-1);
  const oldSig = signChallenge(oldNode.sec, { purpose: "signal-node-auth", clusterId, nodeId: oldNode.nodeId, nonce: oldChal.nonce, ts: T0 });
  await h.send(oldConn.serverWs, { type: "cluster-node-auth", cert: oldNode.cert, ts: T0, challengeSigB64: oldSig });
  assert.equal(oldConn.serverWs.sent.at(-1).code, "upgrade_required");
  assert.equal(oldConn.serverWs.closeCode, 1008);

  // 2. D1 Grant Table: non-holder claim while lease is LIVE MUST fail with lease_held even with forceDataLoss: true!
  await h.send(db2Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_live",
    expectedEpoch: 1,
    systemId: "7451829301928374651",
    timeline: 1,
    flushLsn: "0/2000100",
    forceDataLoss: true,
  });
  const liveRej = db2Conn.serverWs.sent.at(-1);
  assert.equal(liveRej.type, "cluster-db-claim-rejected");
  assert.equal(liveRej.reqId, "c_live");
  assert.equal(liveRej.code, "lease_held");
  assert.equal(liveRej.retryAfterMs, 20_000);

  // Worker role is never eligible
  await h.send(workerConn.serverWs, { type: "cluster-db-claim", reqId: "c_wrk", expectedEpoch: 1, systemId: "7451829301928374651", timeline: 1, flushLsn: "0/2000100" });
  assert.equal(workerConn.serverWs.sent.at(-1).code, "not_eligible");

  // 3. Holder renews lease advancing flushLsn + sets 1-member sync set
  h.advanceTime(5_000);
  await h.send(ctrlConn.serverWs, {
    type: "cluster-db-renew",
    reqId: "ren1",
    dbEpoch: 1,
    timeline: 1,
    flushLsn: "0/2000500",
  });
  const renOk = ctrlConn.serverWs.sent.at(-1);
  assert.equal(renOk.type, "cluster-db-renew-ok");
  assert.equal(renOk.reqId, "ren1");
  assert.equal(renOk.lease.leaseExpiresAt, T0 + 25_000);
  assert.equal(renOk.lease.flushLsn, "0/2000500");

  await h.send(ctrlConn.serverWs, {
    type: "cluster-db-sync-set",
    reqId: "ss1",
    dbEpoch: 1,
    syncStandbySet: [db2.nodeId],
    syncEffective: "sync",
  });
  assert.equal(ctrlConn.serverWs.sent.find((m) => m.type === "cluster-db-sync-set-ok").lease.syncEffective, "sync");

  // 4. Advance past lease expiry -> alarm fires cluster-db-lease-expired
  h.advanceTime(20_000);
  await handleRoomAlarm(h.ctx, h.getNow());
  assert.ok(db2Conn.serverWs.sent.some((m) => m.type === "cluster-db-lease-expired" && m.dbEpoch === 1));

  // Non-sync member (web3) rejected with not_in_sync_set; behind lineage rejected with lineage_behind
  await h.send(web3Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_w3",
    expectedEpoch: 1,
    systemId: "7451829301928374651",
    timeline: 1,
    flushLsn: "0/2000500",
  });
  assert.equal(web3Conn.serverWs.sent.at(-1).code, "not_in_sync_set");

  await h.send(db2Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_behind",
    expectedEpoch: 1,
    systemId: "7451829301928374651",
    timeline: 1,
    flushLsn: "0/2000400",
  });
  assert.equal(db2Conn.serverWs.sent.at(-1).code, "lineage_behind");

  // 5. Double-promote race: db2 wins CAS (epoch 1 -> 2), concurrent web3 (even forced) gets epoch_conflict!
  await h.send(db2Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_win",
    expectedEpoch: 1,
    systemId: "7451829301928374651",
    timeline: 1,
    flushLsn: "0/2000500",
  });
  const winMsg = db2Conn.serverWs.sent.find((m) => m.type === "cluster-db-claim-ok" && m.reqId === "c_win");
  assert.ok(winMsg);
  assert.equal(winMsg.lease.dbEpoch, 2);
  assert.equal(winMsg.lease.primaryNodeId, db2.nodeId);

  await h.send(web3Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_lose",
    expectedEpoch: 1,
    systemId: "7451829301928374651",
    timeline: 1,
    flushLsn: "0/2000500",
    forceDataLoss: true,
  });
  assert.equal(web3Conn.serverWs.sent.at(-1).code, "epoch_conflict");

  // 6. DO-state handoff (db2 -> web3) rejects renew on db2 once handoff started, commits 2 -> 3 on web3!
  await h.send(db2Conn.serverWs, {
    type: "cluster-db-handoff",
    reqId: "ho1",
    expectedEpoch: 2,
    targetNodeId: web3.nodeId,
    systemId: "7451829301928374651",
    timeline: 2,
    shutdownCheckpointLsn: "0/2000900",
  });
  assert.ok(db2Conn.serverWs.sent.some((m) => m.type === "cluster-db-handoff-ok" && m.reqId === "ho1"));

  // Renew on db2 during handoff MUST be rejected!
  await h.send(db2Conn.serverWs, { type: "cluster-db-renew", reqId: "ren_ho", dbEpoch: 2 });
  assert.equal(db2Conn.serverWs.sent.at(-1).code, "handoff_in_progress");

  // web3 claims handoff cleanly (epoch 2 -> 3) inside live lease window!
  await h.send(web3Conn.serverWs, {
    type: "cluster-db-claim",
    reqId: "c_ho",
    mode: "handoff",
    expectedEpoch: 2,
    systemId: "7451829301928374651",
    timeline: 2,
    flushLsn: "0/2000900",
  });
  const hoWin = web3Conn.serverWs.sent.find((m) => m.type === "cluster-db-claim-ok" && m.reqId === "c_ho");
  assert.ok(hoWin);
  assert.equal(hoWin.lease.dbEpoch, 3);
  assert.equal(hoWin.lease.primaryNodeId, web3.nodeId);

  // 7. Non-closing dedicated lease rate bucket: 35 rapid renews reject with rate_limited WITHOUT closing socket!
  let rateLimitedCount = 0;
  for (let i = 0; i < 35; i++) {
    await h.send(web3Conn.serverWs, { type: "cluster-db-renew", reqId: `rl_${i}`, dbEpoch: 3 });
    if (web3Conn.serverWs.sent.at(-1).code === "rate_limited") rateLimitedCount += 1;
  }
  assert.ok(rateLimitedCount >= 5, "Dedicated lease bucket must reject excess frames");
  assert.equal(web3Conn.serverWs.closed, false, "Dedicated lease bucket must NEVER close node WebSocket");
});

test("Database HA dbCharter pgMajor (17, 18, 19) locking, backward-compatible v1 charters, and strict invalid pgMajor rejection", async () => {
  assert.deepEqual(SUPPORTED_PG_MAJORS, [17, 18, 19]);
  assert.equal(DEFAULT_PG_MAJOR, 19);
  assert.equal(DB_CHARTER_PAYLOAD_KEYS.length, 16);
  assert.equal(DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR.length, 17);
  assert.deepEqual(
    [...DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR].sort(),
    [...DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR],
    "DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR must be in exact sorted JCS order"
  );

  const T0 = 1_787_000_000_000;
  const fx = makeTestClusterFixture(T0);
  const clusterId = fx.root.clusterId;
  const kp = computeClusterKnockPair(clusterId, fx.root.viewerKey);
  const utf8 = new TextEncoder();

  function signRawCharterPayload(payload) {
    const signingInput = concatBytes(DOM_DB_CHARTER, utf8.encode(jcsStringify(payload)));
    const sigBytes = ml_dsa87.sign(signingInput, fx.rootSec);
    return { payload, sigB64: bytesToBase64Url(sigBytes) };
  }

  // 1. Legacy 16-key v1 charter (no pgMajor) stays 100% valid and defaults to PG 17
  const legacyPg = signDbCharter(fx.rootSec, fx.rootPub, {
    clusterId,
    charterEpoch: 1,
    mode: "replicated_ha",
    engine: "postgres",
    dbName: "demo_dev",
    updatedAt: T0,
  });
  assert.equal(Object.keys(legacyPg.payload).length, 16);
  assert.equal("pgMajor" in legacyPg.payload, false);
  const vLegacy = verifyDbCharter(legacyPg, { expectedClusterId: clusterId });
  assert.equal(vLegacy.ok, true);
  assert.equal(getCharterPgMajor(vLegacy.payload), 17);
  assert.equal(getCharterPgMajor({ engine: "sqlite" }), null);

  // 2. Valid 17-key charters for PG 17, 18, 19 and SQLite (pgMajor: null)
  for (const [idx, major] of SUPPORTED_PG_MAJORS.entries()) {
    const signed = signDbCharter(fx.rootSec, fx.rootPub, {
      clusterId,
      charterEpoch: idx + 2,
      mode: "replicated_ha",
      engine: "postgres",
      pgMajor: major,
      dbName: "demo_dev",
      updatedAt: T0 + idx,
    });
    assert.equal(Object.keys(signed.payload).length, 17);
    assert.equal(signed.payload.pgMajor, major);
    const verified = verifyDbCharter(signed, { expectedClusterId: clusterId });
    assert.equal(verified.ok, true, `pgMajor=${major} must verify cleanly`);
    assert.equal(getCharterPgMajor(verified.payload), major);
  }

  const sqliteSigned = signDbCharter(fx.rootSec, fx.rootPub, {
    clusterId,
    charterEpoch: 10,
    mode: "replicated_ha",
    engine: "sqlite",
    pgMajor: null,
    dbName: "demo_dev",
    updatedAt: T0 + 10,
  });
  assert.equal(Object.keys(sqliteSigned.payload).length, 17);
  assert.equal(sqliteSigned.payload.pgMajor, null);
  const vSqlite = verifyDbCharter(sqliteSigned, { expectedClusterId: clusterId });
  assert.equal(vSqlite.ok, true, "SQLite charter with pgMajor=null must verify");
  assert.equal(getCharterPgMajor(vSqlite.payload), null);

  // 3. Invalid pgMajor values MUST throw in signDbCharter AND fail verifyDbCharter even when validly signed
  const basePayload = {
    v: 1,
    clusterId,
    rootPubKeyB64: fx.root.rootPubKeyB64,
    charterEpoch: 20,
    mode: "replicated_ha",
    engine: "postgres",
    dbName: "demo_dev",
    eligibleRoles: ["control", "db", "web"],
    eligibleNodeIds: [],
    syncPolicy: "async",
    syncDegradePolicy: "manual_warn",
    autoFailover: false,
    leaseTtlMs: 20_000,
    externalTargetHash: null,
    externalAllowedAuth: ["scram-sha-256"],
    updatedAt: T0 + 20,
  };

  for (const badCase of [
    { label: "pg 16", engine: "postgres", pgMajor: 16 },
    { label: "pg 20", engine: "postgres", pgMajor: 20 },
    { label: "pg string '19'", engine: "postgres", pgMajor: "19" },
    { label: "pg null", engine: "postgres", pgMajor: null },
    { label: "pg float 18.5", engine: "postgres", pgMajor: 18.5 },
    { label: "sqlite with pgMajor 19", engine: "sqlite", pgMajor: 19 },
  ]) {
    assert.throws(
      () =>
        signDbCharter(fx.rootSec, fx.rootPub, {
          clusterId,
          charterEpoch: 20,
          mode: "replicated_ha",
          engine: badCase.engine,
          pgMajor: badCase.pgMajor,
          dbName: "demo_dev",
          updatedAt: T0 + 20,
        }),
      /pgMajor/i,
      `signDbCharter must reject ${badCase.label}`
    );

    const forged = signRawCharterPayload({
      ...basePayload,
      engine: badCase.engine,
      pgMajor: badCase.pgMajor,
    });
    const res = verifyDbCharter(forged, { expectedClusterId: clusterId });
    assert.equal(res.ok, false, `verifyDbCharter must reject forged ${badCase.label}`);
  }

  // Tampering pgMajor on a valid signed charter fails signature verification
  const validPg19 = signDbCharter(fx.rootSec, fx.rootPub, {
    clusterId,
    charterEpoch: 25,
    mode: "replicated_ha",
    engine: "postgres",
    pgMajor: 19,
    dbName: "demo_dev",
    updatedAt: T0 + 25,
  });
  const tampered = { ...validPg19, payload: { ...validPg19.payload, pgMajor: 17 } };
  assert.equal(verifyDbCharter(tampered, { expectedClusterId: clusterId }).ok, false);

  // 4. Signal Worker DO accepts pgMajor=19 charter, persists it to joining nodes, and rejects forged pgMajor=20 with 1008
  const h = createHarness({}, null, { startTime: T0 });
  const ctrl = fx.createNode({ label: "ctrl-1", role: "control", variant: "blue", ttlMs: 600_000 });
  const web2 = fx.createNode({ label: "web-2", role: "web", variant: "blue", ttlMs: 600_000 });
  const ctrlConn = await authClusterNode(h, clusterId, ctrl, {
    serveWeb: true,
    viewerKnockHash: kp.viewerKnockHash,
    haProtoVersion: 1,
  });

  await h.send(ctrlConn.serverWs, {
    type: "cluster-db-charter-update",
    reqId: "pg19_ok",
    dbCharter: validPg19,
    initialLease: { systemId: "7451829301928374651", timeline: 1, flushLsn: "0/2000100" },
  });
  const okMsg = ctrlConn.serverWs.sent.find((m) => m.type === "cluster-db-charter-ok" && m.reqId === "pg19_ok");
  assert.ok(okMsg, "Signal Worker DO must accept valid pgMajor=19 dbCharter");
  assert.equal(okMsg.charterEpoch, 25);

  // Joining node receives persisted dbCharter with pgMajor=19 intact
  const web2Conn = await authClusterNode(h, clusterId, web2, { serveWeb: true, haProtoVersion: 1 });
  const readyMsg = web2Conn.serverWs.sent.find((m) => m.type === "cluster-node-ready");
  assert.equal(readyMsg?.dbCharter?.payload?.pgMajor, 19);

  // Forged pgMajor=20 charter submitted to DO is rejected with db_charter_rejected and close 1008
  const forgedPg20 = signRawCharterPayload({ ...basePayload, charterEpoch: 26, pgMajor: 20 });
  await h.send(ctrlConn.serverWs, {
    type: "cluster-db-charter-update",
    reqId: "pg20_bad",
    dbCharter: forgedPg20,
  });
  const badMsg = ctrlConn.serverWs.sent.find((m) => m.type === "error" && m.reqId === "pg20_bad");
  assert.equal(badMsg?.code, "db_charter_rejected");
  assert.equal(ctrlConn.serverWs.closeCode, 1008);
});
