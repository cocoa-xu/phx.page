import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

import {
  MSG,
  generateRoomCredentials,
  computeAuthProof,
  decodeFrame,
  encodeJsonFrames,
  decodeJsonPayload,
  extractDtlsFingerprintFromSdp,
  randomHex,
} from "../../public/p2p_protocol.js";
import { createP2pHost, PREVIEW_RELOAD_DEBOUNCE_MS } from "../../public/__phx/p2p/host_gateway.js";
import { createPeerSessionManager } from "../../public/__phx/p2p/peer_session.js";
import { createClusterManager } from "../../public/cluster_manager.js";
import { createClusterStore } from "../../public/cluster_store.js";
import { createP2pViewerClient } from "../../public/share_viewer.js";
import {
  createViewerChannelIO,
  PREVIEW_RELOAD_MIN_INTERVAL_MS,
} from "../../public/__phx/share/viewer_channel.js";
import {
  registerPreviewReloadListener,
  createShareSwBridge,
} from "../../public/__phx/share/sw_bridge.js";
import {
  createVmFileOpsController,
  isCompileResponseOk as isVmCompileOk,
} from "../../public/__phx/ide/vm/vm_file_ops.js";
import {
  createClusterCodeSyncAdapter,
  sha256HexBrowser,
  isCompileResponseOk as isSyncCompileOk,
} from "../../public/__phx/ide/share/cluster_code_sync_adapter.js";
import {
  ROOT,
  createMockRtcEnvironment,
  waitUntil,
} from "../helpers/cluster_fixtures.mjs";

const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function createFakeCtrlDc() {
  const sent = [];
  return {
    label: "ctrl",
    readyState: "open",
    bufferedAmount: 0,
    sent,
    send(bytes) {
      sent.push(new Uint8Array(bytes));
    },
    close() {
      this.readyState = "closed";
    },
  };
}

function createLegacyViewerRig(MockRTCPeerConnection, { roomId, secret, sendSignal }) {
  const pc = new MockRTCPeerConnection();
  const receivedCtrl = [];
  let ctrlDc = null;
  let httpDc = null;
  let authenticated = false;

  pc.ondatachannel = (ev) => {
    const dc = ev.channel;
    if (dc.label === "http") {
      httpDc = dc;
      return;
    }
    if (dc.label !== "ctrl") return;
    ctrlDc = dc;
    dc.onmessage = async (msgEv) => {
      const frame = decodeFrame(msgEv.data);
      const payload = decodeJsonPayload(frame.payload);
      receivedCtrl.push({ type: frame.type, payload });
      if (frame.type === MSG.AUTH_CHALLENGE) {
        const viewerNonce = randomHex(32);
        const hostDtlsFp = extractDtlsFingerprintFromSdp(pc.remoteDescription?.sdp);
        const viewerDtlsFp = extractDtlsFingerprintFromSdp(pc.localDescription?.sdp);
        const proof = await computeAuthProof(secret, {
          roomId,
          hostNonce: payload.hostNonce,
          viewerNonce,
          hostDtlsFp,
          viewerDtlsFp,
          role: "viewer",
        });
        // Legacy viewer omits caps field in AUTH_RESPONSE
        const frames = encodeJsonFrames(MSG.AUTH_RESPONSE, 0, {
          type: "auth-response",
          viewerNonce,
          proof,
        });
        for (const f of frames) dc.send(f);
      } else if (frame.type === MSG.AUTH_OK) {
        authenticated = true;
      }
    };
  };

  async function handleOffer(payload) {
    if (payload?.type !== "offer") return;
    await pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    sendSignal({ type: "answer", sdp: answer.sdp });
  }

  return {
    pc,
    handleOffer,
    getCtrlDc: () => ctrlDc,
    getHttpDc: () => httpDc,
    isAuthenticated: () => authenticated,
    receivedCtrl,
  };
}

function createCapableViewerRig(MockRTCPeerConnection, { roomId, secret, sendSignal, caps = ["preview-reload"] }) {
  const pc = new MockRTCPeerConnection();
  const receivedCtrl = [];
  let ctrlDc = null;
  let authenticated = false;

  pc.ondatachannel = (ev) => {
    const dc = ev.channel;
    if (dc.label !== "ctrl") return;
    ctrlDc = dc;
    dc.onmessage = async (msgEv) => {
      const frame = decodeFrame(msgEv.data);
      const payload = decodeJsonPayload(frame.payload);
      receivedCtrl.push({ type: frame.type, payload });
      if (frame.type === MSG.AUTH_CHALLENGE) {
        const viewerNonce = randomHex(32);
        const hostDtlsFp = extractDtlsFingerprintFromSdp(pc.remoteDescription?.sdp);
        const viewerDtlsFp = extractDtlsFingerprintFromSdp(pc.localDescription?.sdp);
        const proof = await computeAuthProof(secret, {
          roomId,
          hostNonce: payload.hostNonce,
          viewerNonce,
          hostDtlsFp,
          viewerDtlsFp,
          role: "viewer",
        });
        const frames = encodeJsonFrames(MSG.AUTH_RESPONSE, 0, {
          type: "auth-response",
          viewerNonce,
          proof,
          caps,
        });
        for (const f of frames) dc.send(f);
      } else if (frame.type === MSG.AUTH_OK) {
        authenticated = true;
      }
    };
  };

  async function handleOffer(payload) {
    if (payload?.type !== "offer") return;
    await pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    sendSignal({ type: "answer", sdp: answer.sdp });
  }

  return {
    pc,
    handleOffer,
    getCtrlDc: () => ctrlDc,
    isAuthenticated: () => authenticated,
    receivedCtrl,
  };
}

test("A2.1 MSG.PREVIEW_RELOAD uses unused ID 0x0B and round-trips through frame codec", () => {
  assert.equal(MSG.PREVIEW_RELOAD, 0x0b);
  const values = Object.values(MSG);
  assert.equal(new Set(values).size, values.length, "All MSG IDs must be unique");

  const frames = encodeJsonFrames(MSG.PREVIEW_RELOAD, 0, {
    type: "preview-reload",
    reason: "file-saved",
    ts: 123456,
  });
  assert.equal(frames.length, 1);
  const decoded = decodeFrame(frames[0]);
  assert.equal(decoded.type, MSG.PREVIEW_RELOAD);
  assert.equal(decoded.streamId, 0);
  assert.equal(decoded.fin, true);
  assert.deepEqual(decodeJsonPayload(decoded.payload), {
    type: "preview-reload",
    reason: "file-saved",
    ts: 123456,
  });
});

test("A2.2 Capability negotiation sends MSG.PREVIEW_RELOAD only to capable viewers and suppresses legacy viewers", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { roomId, secret } = generateRoomCredentials();
  const rigs = new Map();

  const host = createP2pHost({
    approvalMode: "open",
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    previewReloadDebounceMs: 25,
  });

  host.startClusterNodeMode({
    clusterId: roomId,
    secret,
    approvalMode: "open",
    sendSignal: (peerId, payload) => {
      void rigs.get(peerId)?.handleOffer(payload);
    },
  });

  const capable = createCapableViewerRig(MockRTCPeerConnection, {
    roomId,
    secret,
    sendSignal: (payload) => host.handleClusterSignal("peer-new", payload),
  });
  const legacy = createLegacyViewerRig(MockRTCPeerConnection, {
    roomId,
    secret,
    sendSignal: (payload) => host.handleClusterSignal("peer-old", payload),
  });
  rigs.set("peer-new", capable);
  rigs.set("peer-old", legacy);

  host.handleClusterPeerJoined("peer-new");
  host.handleClusterPeerJoined("peer-old");

  await waitUntil(() => capable.isAuthenticated() && legacy.isAuthenticated(), 2000);

  assert.equal(host.notifyViewersReload("file-saved"), true);
  await waitUntil(
    () => capable.receivedCtrl.some((m) => m.type === MSG.PREVIEW_RELOAD),
    1000
  );
  await sleep(60);

  const newReloads = capable.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD);
  const oldReloads = legacy.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD);
  assert.equal(newReloads.length, 1);
  assert.equal(newReloads[0].payload.type, "preview-reload");
  assert.equal(newReloads[0].payload.reason, "file-saved");
  assert.equal(oldReloads.length, 0, "Legacy viewer without caps must NEVER receive MSG.PREVIEW_RELOAD");

  host.stop();
});

test("A2.3 peer_session sendPreviewReload enforces authentication, capability flag, and open channel", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { roomId, secret } = generateRoomCredentials();
  const peers = new Map();
  let offerToLegacy = null;
  let offerToCapable = null;

  const mgr = createPeerSessionManager({
    PcCtor: MockRTCPeerConnection,
    peers,
    getRoomId: () => roomId,
    getSecret: () => secret,
    isLive: () => true,
    emitState: () => {},
    sendSignal: (obj) => {
      if (obj.to === "p-cap") offerToCapable?.handleOffer(obj.payload);
      if (obj.to === "p-leg") offerToLegacy?.handleOffer(obj.payload);
    },
    resolveVm: () => null,
    httpHandler: { handleHttpFrame: async () => {} },
    log: () => {},
  });

  offerToCapable = createCapableViewerRig(MockRTCPeerConnection, {
    roomId,
    secret,
    sendSignal: (payload) => void mgr.handleIncomingSignal("p-cap", payload),
  });
  offerToLegacy = createLegacyViewerRig(MockRTCPeerConnection, {
    roomId,
    secret,
    sendSignal: (payload) => void mgr.handleIncomingSignal("p-leg", payload),
  });

  const capPeer = mgr.createPeerSession("p-cap", []);
  const legPeer = mgr.createPeerSession("p-leg", []);

  // Pre-auth must return false and send nothing
  assert.equal(capPeer.supportsPreviewReload, false);
  assert.equal(await capPeer.sendPreviewReload("pre-auth"), false);

  await waitUntil(() => capPeer.authenticated && legPeer.authenticated, 2000);

  assert.equal(capPeer.supportsPreviewReload, true);
  assert.equal(legPeer.supportsPreviewReload, false);
  assert.equal(await legPeer.sendPreviewReload("file-saved"), false);
  assert.equal(await capPeer.sendPreviewReload("file-saved"), true);

  await waitUntil(
    () => offerToCapable.receivedCtrl.some((m) => m.type === MSG.PREVIEW_RELOAD),
    1000
  );
  assert.equal(
    offerToLegacy.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD).length,
    0
  );

  mgr.closeAllPeers("done");
  assert.equal(capPeer.supportsPreviewReload, false);
  assert.equal(await capPeer.sendPreviewReload("after-close"), false);
});

test("A2.4 Host gateway enforces 200ms debounce coalescing and cancels pending timer on stop()", async () => {
  assert.equal(PREVIEW_RELOAD_DEBOUNCE_MS, 200);
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { roomId, secret } = generateRoomCredentials();
  let viewerRig = null;

  const host = createP2pHost({
    approvalMode: "open",
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });

  host.startClusterNodeMode({
    clusterId: roomId,
    secret,
    approvalMode: "open",
    sendSignal: (_peerId, payload) => {
      void viewerRig?.handleOffer(payload);
    },
  });

  viewerRig = createCapableViewerRig(MockRTCPeerConnection, {
    roomId,
    secret,
    sendSignal: (payload) => host.handleClusterSignal("peer-1", payload),
  });

  host.handleClusterPeerJoined("peer-1");
  await waitUntil(() => viewerRig.isAuthenticated(), 2000);

  // Rapid burst of 4 saves within 60ms must coalesce into ONE reload after 200ms
  host.notifyViewersReload("save-1");
  await sleep(20);
  host.notifyViewersReload("save-2");
  await sleep(20);
  host.notifyViewersReload("save-3");
  await sleep(20);
  host.notifyViewersReload("save-4");

  await sleep(90);
  assert.equal(
    viewerRig.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD).length,
    0,
    "Should still be debouncing before 200ms elapses"
  );

  await waitUntil(
    () => viewerRig.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD).length === 1,
    1000
  );
  await sleep(100);

  const reloads = viewerRig.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD);
  assert.equal(reloads.length, 1, "Rapid saves must coalesce into a single MSG.PREVIEW_RELOAD");
  assert.equal(reloads[0].payload.reason, "save-4");

  // Pending timer must be cleared on stop() so no reload is sent after stop
  host.notifyViewersReload("should-not-fire");
  await sleep(20);
  host.stop();
  await sleep(260);
  assert.equal(
    viewerRig.receivedCtrl.filter((m) => m.type === MSG.PREVIEW_RELOAD).length,
    1,
    "stop() must cancel pending preview reload debounce timer"
  );
  assert.equal(host.notifyViewersReload("when-stopped"), false);
});

test("A2.5 Viewer channel enforces 1,000ms reload interval, failover suppression, pre-auth rejection, and zero etagCache churn", async () => {
  assert.equal(PREVIEW_RELOAD_MIN_INTERVAL_MS, 1000);

  let fakeNow = 10_000;
  let failoverActive = false;
  const reloads = [];

  const session = {
    state: "live",
    authenticated: true,
    closed: false,
    mode: "P2P Direct",
    rttMs: 10,
    ctrlDc: createFakeCtrlDc(),
    httpDc: {
      readyState: "open",
      bufferedAmount: 0,
      sentFrames: [],
      send(bytes) {
        this.sentFrames.push(new Uint8Array(bytes));
      },
    },
    pc: null,
    activeTargetNodeId: "n1",
  };

  const io = createViewerChannelIO({
    session,
    isClusterMode: true,
    effectiveRoomId: "room_throttle_test_123",
    secret: "secret_value_at_least_16_chars",
    setState: (st) => { session.state = st; },
    emitStats: () => {},
    maybeMarkLive: () => {},
    clearLivenessProbe: () => {},
    triggerClusterFailover: () => {},
    teardown: () => { session.closed = true; },
    onPreviewReload: (payload) => reloads.push({ ...payload, at: fakeNow }),
    isFailoverActive: () => failoverActive,
    minReloadIntervalMs: 1000,
    now: () => fakeNow,
  });

  const sendReload = async (reason) => {
    const frames = encodeJsonFrames(MSG.PREVIEW_RELOAD, 0, {
      type: "preview-reload",
      reason,
      ts: fakeNow,
    });
    for (const f of frames) {
      await io.handleCtrlFrame(f);
    }
  };

  // First reload fires immediately on leading edge
  await sendReload("save-1");
  assert.equal(reloads.length, 1);
  assert.equal(reloads[0].reason, "save-1");

  // Burst within 1,000ms is throttled (does NOT fire synchronously)
  fakeNow = 10_200;
  await sendReload("save-2");
  fakeNow = 10_500;
  await sendReload("save-3");
  assert.equal(reloads.length, 1, "Second/third reloads inside 1000ms window must be throttled");

  // While failover is active, incoming reload is skipped AND clears queued trailing reload
  failoverActive = true;
  fakeNow = 10_600;
  await sendReload("during-failover");
  await sleep(50);
  assert.equal(reloads.length, 1, "Failover must suppress and clear pending reloads");

  // Also skipped when session.state === "reconnecting"
  failoverActive = false;
  session.state = "reconnecting";
  fakeNow = 12_000;
  await sendReload("during-reconnecting");
  assert.equal(reloads.length, 1, "session.state === reconnecting must suppress reloads");

  // Once live again and >= 1000ms after last reload, reload fires immediately
  session.state = "live";
  fakeNow = 12_000;
  await sendReload("after-recovery");
  assert.equal(reloads.length, 2);
  assert.equal(reloads[1].reason, "after-recovery");

  // Verify trailing coalesced reload fires with short custom interval
  const shortReloads = [];
  let realClock = 0;
  const ioShort = createViewerChannelIO({
    session: { ...session, ctrlDc: createFakeCtrlDc() },
    isClusterMode: false,
    effectiveRoomId: "room_short_test_1234",
    secret: "secret_value_at_least_16_chars",
    setState: () => {},
    emitStats: () => {},
    maybeMarkLive: () => {},
    clearLivenessProbe: () => {},
    triggerClusterFailover: () => {},
    teardown: () => {},
    onPreviewReload: (p) => shortReloads.push(p),
    minReloadIntervalMs: 80,
    now: () => Date.now(),
  });

  const pushShort = async (reason) => {
    for (const f of encodeJsonFrames(MSG.PREVIEW_RELOAD, 0, { type: "preview-reload", reason, ts: ++realClock })) {
      await ioShort.handleCtrlFrame(f);
    }
  };
  await pushShort("burst-1");
  await pushShort("burst-2");
  await pushShort("burst-3");
  assert.equal(shortReloads.length, 1);
  assert.equal(shortReloads[0].reason, "burst-1");
  await waitUntil(() => shortReloads.length === 2, 500);
  assert.equal(shortReloads[1].reason, "burst-3", "Trailing coalesced reload must carry latest payload");

  // Verify pre-auth MSG.PREVIEW_RELOAD fails closed
  const unauthIo = createViewerChannelIO({
    session: { ...session, authenticated: false, state: "authenticating" },
    isClusterMode: false,
    effectiveRoomId: "room_unauth_test_123",
    secret: "secret_value_at_least_16_chars",
    setState: () => {},
    emitStats: () => {},
    maybeMarkLive: () => {},
    clearLivenessProbe: () => {},
    triggerClusterFailover: () => {},
    teardown: () => {},
  });
  const preAuthFrame = encodeJsonFrames(MSG.PREVIEW_RELOAD, 0, { reason: "evil" })[0];
  await assert.rejects(
    () => unauthIo.handleCtrlFrame(preAuthFrame),
    /Unexpected pre-auth ctrl frame type/
  );

  // Verify etagCache is preserved across MSG.PREVIEW_RELOAD (zero churn)
  const req1Promise = io.httpRequest({ method: "GET", path: "/assets/app.js", headers: [] });
  await waitUntil(() => session.httpDc.sentFrames.length >= 1, 500);
  const headFrame1 = decodeFrame(session.httpDc.sentFrames[0]);
  const sid1 = headFrame1.streamId;
  for (const f of encodeJsonFrames(MSG.HTTP_RES_HEAD, sid1, {
    status: 200,
    statusText: "OK",
    headers: [["etag", '"v1-etag"'], ["content-type", "application/javascript"]],
  })) {
    await io.handleHttpFrame(f);
  }
  const bodyBytes = new TextEncoder().encode("console.log('ok');");
  const { encodeChunkedFrames } = await import("../../public/p2p_protocol.js");
  for (const f of encodeChunkedFrames(MSG.HTTP_RES_BODY, sid1, bodyBytes)) {
    await io.handleHttpFrame(f);
  }
  const res1 = await req1Promise;
  assert.equal(res1.status, 200);

  // Trigger preview reload and verify next GET still sends If-None-Match from intact etagCache
  fakeNow = 15_000;
  await sendReload("etag-check");
  assert.equal(reloads.length, 3);

  session.httpDc.sentFrames.length = 0;
  const req2Promise = io.httpRequest({ method: "GET", path: "/assets/app.js", headers: [] });
  await waitUntil(() => session.httpDc.sentFrames.length >= 1, 500);
  const req2Head = decodeJsonPayload(decodeFrame(session.httpDc.sentFrames[0]).payload);
  const inm = req2Head.headers.find(([k]) => k.toLowerCase() === "if-none-match");
  assert.deepEqual(inm, ["If-None-Match", '"v1-etag"'], "etagCache must remain intact across MSG.PREVIEW_RELOAD");
  io.failAllPending("cleanup");
  await req2Promise.catch(() => {});
});

test("A2.6 End-to-end createP2pHost -> createP2pViewerClient -> sw_bridge preview reload dispatch", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { roomId, secret } = generateRoomCredentials();
  let viewerWs = null;
  const host = createP2pHost({
    approvalMode: "open",
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    previewReloadDebounceMs: 20,
  });

  host.startClusterNodeMode({
    clusterId: roomId,
    secret,
    approvalMode: "open",
    sendSignal: (_peerId, payload) => {
      viewerWs?.onmessage?.({
        data: JSON.stringify({ type: "signal", from: "host", payload }),
      });
    },
  });

  class MockViewerWs {
    constructor() {
      this.readyState = 0;
      viewerWs = this;
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
      });
    }
    send(raw) {
      const msg = JSON.parse(String(raw));
      if (msg.type === "viewer-join") {
        this.onmessage?.({ data: JSON.stringify({ type: "joined", iceServers: [] }) });
        host.handleClusterPeerJoined("viewer-real-1");
      } else if (msg.type === "signal") {
        host.handleClusterSignal("viewer-real-1", msg.payload);
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  const received = [];
  const unsub = registerPreviewReloadListener(roomId, (payload) => received.push(payload));

  // Also test createShareSwBridge start/stop lifecycle registers and cleans up
  const swListeners = [];
  const winListeners = [];
  const origNav = globalThis.navigator;
  const origWin = globalThis.window;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      serviceWorker: {
        addEventListener: (t, fn) => swListeners.push([t, fn]),
        controller: { postMessage: () => {} },
      },
    },
  });
  Object.defineProperty(globalThis, "window", {
    configurable: true,
    value: {
      location: { origin: "https://live.phx.page" },
      addEventListener: (t, fn) => winListeners.push([t, fn]),
    },
  });

  const bridgeReceived = [];
  const bridge = createShareSwBridge({
    viewerHostToken: "tok-1",
    viewerFrame: {},
    roomId,
    getActiveClient: () => client,
    onGuestTitle: () => {},
    onPreviewReload: (payload) => bridgeReceived.push(payload),
  });
  bridge.start();

  const client = createP2pViewerClient({
    mode: "room",
    roomId,
    secret,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockViewerWs,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });

  try {
    await client.connect();
    assert.equal(client.getState().state, "live");

    // Host triggers debounced reload -> real viewer_client advertised caps:["preview-reload"] -> sw_bridge receives it!
    host.notifyViewersReload("file-saved");
    await waitUntil(() => received.length === 1 && bridgeReceived.length === 1, 1000);
    assert.equal(received[0].reason, "file-saved");
    assert.equal(bridgeReceived[0].reason, "file-saved");

    bridge.stop();
  } finally {
    unsub();
    client.disconnect("test-done");
    host.stop();
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: origNav });
    Object.defineProperty(globalThis, "window", { configurable: true, value: origWin });
  }
});

test("A2.7 vm_file_ops compile-OK gate notifies viewers on 200 and opaqueredirect, suppresses >= 500 and fetch errors", async () => {
  assert.equal(isVmCompileOk({ type: "opaqueredirect", status: 0 }), true);
  assert.equal(isVmCompileOk({ type: "basic", status: 200 }), true);
  assert.equal(isVmCompileOk({ type: "basic", status: 302 }), true);
  assert.equal(isVmCompileOk({ type: "basic", status: 404 }), true);
  assert.equal(isVmCompileOk({ type: "basic", status: 500 }), false);
  assert.equal(isVmCompileOk({ type: "basic", status: 502 }), false);
  assert.equal(isVmCompileOk({ type: "basic", status: 503 }), false);
  assert.equal(isVmCompileOk({ type: "error", status: 0 }), false);
  assert.equal(isVmCompileOk(null), false);

  let nextFetchImpl = async () => ({ type: "basic", status: 200 });
  const hostReloads = [];
  const viewerReloads = [];

  const mockVm = {
    async exec(_cmd, _args) {
      return { exitCode: 0, stdout: "FREE\n", stderr: "" };
    },
    async spawn() {
      return {
        stdin: {
          getWriter: () => ({
            write: async () => {},
            close: async () => {},
            releaseLock: () => {},
          }),
        },
        stdout: null,
        stderr: null,
        ended: Promise.resolve({ type: "exit", code: 0 }),
        close: async () => {},
      };
    },
  };

  const ctx = {
    win: {
      fetch: (url, init) => nextFetchImpl(url, init),
      confirm: () => true,
    },
    stores: {
      fileBus: {
        evictCodeSyncCacheAndNotify: () => {},
      },
    },
    state: {
      vm: mockVm,
      bootGen: 1,
      clusterManagerInstance: {
        notifyViewersReload: (reason) => viewerReloads.push(reason),
      },
      workspaceDbInstance: { scheduleSyncToOpfs: () => {} },
      workbenchInstance: {
        syncExternalFile: () => {},
        handleRenamedPath: () => {},
        handleDeletedPath: () => {},
      },
    },
    modules: {
      waitForOpfsWorkspaceReady: async () => {},
    },
    actions: {
      reloadPreviewFramePreservingPath: () => hostReloads.push("reloaded"),
      logVm: () => {},
      refreshFileTree: async () => {},
      setSaveMetric: () => {},
    },
    register() {},
  };

  const { vmFileOps } = createVmFileOpsController(ctx);

  // 1. 200 OK -> notifies viewers
  nextFetchImpl = async () => ({ type: "basic", status: 200 });
  await vmFileOps.writeFile("lib/demo_web/live/home_live.ex", "defmodule A do end");
  assert.deepEqual(viewerReloads, ["file-saved"]);

  // 2. opaqueredirect (status 0 with redirect: "manual") -> notifies viewers
  nextFetchImpl = async () => ({ type: "opaqueredirect", status: 0 });
  await vmFileOps.writeFile("lib/demo_web/live/home_live.ex", "defmodule B do end");
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved"]);

  // 3. 500 compile error (Plug.Debugger) -> MUST suppress viewer reload (host still reloads to show error)
  const hostCountBefore500 = hostReloads.length;
  nextFetchImpl = async () => ({ type: "basic", status: 500 });
  await vmFileOps.writeFile("lib/demo_web/live/home_live.ex", "broken syntax");
  assert.equal(hostReloads.length, hostCountBefore500 + 1);
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved"], "500 compile error must NOT notify viewers");

  // 4. Network error (fetch rejects -> null) -> MUST suppress viewer reload
  nextFetchImpl = async () => { throw new Error("network down"); };
  await vmFileOps.writeFile("lib/demo_web/live/home_live.ex", "defmodule C do end");
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved"], "Network failure must NOT notify viewers");

  // 5. renamePath & deletePath honor the same compile-OK gate
  nextFetchImpl = async () => ({ type: "opaqueredirect", status: 0 });
  await vmFileOps.renamePath("lib/a.ex", "lib/b.ex", false);
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved", "file-renamed"]);

  nextFetchImpl = async () => ({ type: "basic", status: 500 });
  await vmFileOps.deletePath("lib/b.ex", false);
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved", "file-renamed"], "500 after delete must NOT notify viewers");

  nextFetchImpl = async () => ({ type: "basic", status: 200 });
  await vmFileOps.deletePath("lib/c.ex", false);
  assert.deepEqual(viewerReloads, ["file-saved", "file-saved", "file-renamed", "file-deleted"]);
});

test("A2.8 cluster_code_sync_adapter enforces compile-OK gate on recompile, notifies on preview tier, and wires onProtocolMismatch", async () => {
  assert.equal(isSyncCompileOk({ type: "opaqueredirect", status: 0 }), true);
  assert.equal(isSyncCompileOk({ type: "basic", status: 200 }), true);
  assert.equal(isSyncCompileOk({ type: "basic", status: 500 }), false);
  assert.equal(isSyncCompileOk(null), false);

  const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "phx-stage-a-sync-")));
  try {
    const binDir = path.join(tmpRoot, "bin");
    const appDir = path.join(tmpRoot, "app");
    const stageRoot = path.join(tmpRoot, ".phx_sync_stage");
    fs.mkdirSync(binDir, { recursive: true });
    fs.mkdirSync(path.join(appDir, "lib/demo_web"), { recursive: true });
    fs.mkdirSync(path.join(appDir, "priv/static"), { recursive: true });

    // Portable shims for macOS test host (realpath -m, sha256sum -c, stat --printf)
    fs.writeFileSync(
      path.join(binDir, "realpath"),
      `#!${process.execPath}\nconst fs = require("fs"), path = require("path");\nconst args = process.argv.slice(2).filter(a => a !== "-m" && a !== "--");\nconst p = args[0] || ".";\ntry { console.log(fs.realpathSync(p)); } catch { console.log(path.resolve(p)); }\n`,
      { mode: 0o755 }
    );
    fs.writeFileSync(
      path.join(binDir, "sha256sum"),
      `#!${process.execPath}\nconst fs = require("fs"), crypto = require("crypto");\nconst file = process.argv.slice(2).find(a => !a.startsWith("-"));\nconst lines = fs.readFileSync(file, "utf8").split(/\\r?\\n/).filter(Boolean);\nfor (const line of lines) {\n  const m = /^([0-9a-f]{64})\\s+(.+)$/.exec(line);\n  if (!m) process.exit(1);\n  const actual = crypto.createHash("sha256").update(fs.readFileSync(m[2])).digest("hex");\n  if (actual !== m[1]) process.exit(1);\n}\n`,
      { mode: 0o755 }
    );
    fs.writeFileSync(
      path.join(binDir, "stat"),
      `#!${process.execPath}\nconst fs = require("fs");\nconst p = process.argv[process.argv.length - 1];\nconst st = fs.statSync(p);\nprocess.stdout.write(st.size + "\\t" + Math.floor(st.mtimeMs / 1000) + "\\t" + p + "\\n");\n`,
      { mode: 0o755 }
    );
    const shEnv = { ...process.env, PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}` };

    let nextFetchImpl = async () => ({ type: "basic", status: 200 });
    const viewerReloads = [];
    const saveMetrics = [];
    const vmLogs = [];
    const mismatchEvents = [];

    const mockVm = {
      async spawn(_cmd, args) {
        const rawAbs = args[args.length - 1];
        const localAbs = rawAbs
          .replace("/workspace/.phx_sync_stage", stageRoot)
          .replace("/workspace/app", appDir);
        const chunks = [];
        return {
          stdin: {
            getWriter: () => ({
              write: async (b) => chunks.push(Buffer.from(b)),
              close: async () => {
                fs.mkdirSync(path.dirname(localAbs), { recursive: true });
                fs.writeFileSync(localAbs, Buffer.concat(chunks));
              },
              releaseLock: () => {},
            }),
          },
          stdout: null,
          stderr: null,
          ended: Promise.resolve({ type: "exit", code: 0 }),
          close: async () => {},
        };
      },
    };

    const ctx = {
      win: { fetch: (u, i) => nextFetchImpl(u, i) },
      stores: {
        fileBus: {
          codeSyncHashCache: new Map(),
          suppressedLocalWritePaths: new Set(),
          runWorkspaceExclusive: (_k, fn) => fn(),
          beginRemoteCodeSync() {},
          endRemoteCodeSync() {},
          isApplyingRemoteCodeSync: () => false,
        },
        dbStore: { getLastDbInfo: () => null },
      },
      state: {
        vm: mockVm,
        bootGen: 1,
        phoenixServerState: "ready",
        clusterManagerInstance: {
          getState: () => ({ activeCluster: { isController: true } }),
          notifyViewersReload: (reason) => viewerReloads.push(reason),
        },
      },
      modules: { waitForOpfsWorkspaceReady: async () => {} },
      actions: {
        async execInVm(script) {
          const localScript = script
            .replaceAll("/workspace/.phx_sync_stage", stageRoot)
            .replaceAll("/workspace/app", appDir);
          const res = spawnSync("/bin/sh", ["-c", localScript], { encoding: "utf8", env: shEnv });
          return { code: res.status ?? 1, stdout: res.stdout || "", stderr: res.stderr || "" };
        },
        refreshFileTree: async () => {},
        reloadPreviewFramePreservingPath: () => {},
        logVm: (line) => vmLogs.push(line),
        setSaveMetric: (msg, level) => saveMetrics.push({ msg, level }),
      },
      register() {},
      isPersistentOpfsActive: () => false,
    };

    const adapter = createClusterCodeSyncAdapter(ctx, {
      onProtocolMismatch: (info) => mismatchEvents.push(info),
    });

    async function applyFile(relPath, content) {
      const bytes = new TextEncoder().encode(content);
      const sha256 = await sha256HexBrowser(bytes);
      return adapter.applyRemoteCodeBatch({
        tag: "blue",
        version: { codeEpoch: 1, updatedByNodeId: "node-2" },
        files: [{ path: relPath, sha256, bytes }],
        deleted: [],
      });
    }

    // 1. recompile tier + 200 OK -> code-synced
    nextFetchImpl = async () => ({ type: "basic", status: 200 });
    await applyFile("lib/demo_web/live.ex", "defmodule Live1 do end");
    assert.deepEqual(viewerReloads, ["code-synced"]);

    // 2. recompile tier + opaqueredirect -> code-synced
    nextFetchImpl = async () => ({ type: "opaqueredirect", status: 0 });
    await applyFile("lib/demo_web/live.ex", "defmodule Live2 do end");
    assert.deepEqual(viewerReloads, ["code-synced", "code-synced"]);

    // 3. recompile tier + 500 compile error -> suppressed
    nextFetchImpl = async () => ({ type: "basic", status: 500 });
    await applyFile("lib/demo_web/live.ex", "defmodule Broken do");
    assert.deepEqual(viewerReloads, ["code-synced", "code-synced"]);
    assert.ok(saveMetrics.some((m) => m.level === "err" && m.msg.includes("HTTP 500")));

    // 4. recompile tier + network failure (null) -> suppressed
    nextFetchImpl = async () => { throw new Error("offline"); };
    await applyFile("lib/demo_web/live.ex", "defmodule Live3 do end");
    assert.deepEqual(viewerReloads, ["code-synced", "code-synced"]);

    // 5. preview tier (static asset) -> preview-synced
    await applyFile("priv/static/app.css", "body { color: blue; }");
    assert.deepEqual(viewerReloads, ["code-synced", "code-synced", "preview-synced"]);

    // 6. onProtocolMismatch callback surfaces calm notice and logs cleanly
    const notice = "Cluster peer is running a newer sync version, reload this tab";
    adapter.onProtocolMismatch({ peerId: "node-9", message: notice });
    assert.ok(saveMetrics.some((m) => m.msg === notice && m.level === "err"));
    assert.ok(vmLogs.some((line) => line.includes(notice)));
    assert.equal(mismatchEvents.length, 1);
    assert.equal(mismatchEvents[0].message, notice);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("A2.9 ClusterManager forwards notifyViewersReload and onProtocolMismatch cleanly", async () => {
  const reloads = [];
  const mismatches = [];
  let capturedSyncOpts = null;

  const store = createClusterStore({ idbFactory: null });
  const mgr = createClusterManager({
    store,
    createP2pHost: () => ({
      startClusterNodeMode: () => {},
      stop: () => {},
      getState: () => ({ viewerCount: 0, activePeers: [], pendingPeers: [] }),
      notifyViewersReload: (reason) => {
        reloads.push(reason);
        return true;
      },
    }),
    createClusterMesh: () => ({
      start: () => {},
      stop: () => {},
      syncTopology: () => {},
      isActiveFor: () => false,
      getStatus: () => ({ active: false }),
      setTagCodeFrameHandler: () => {},
      setCodeSyncPeerHandlers: () => {},
    }),
    createCodeSyncEngine: (opts) => {
      capturedSyncOpts = opts;
      return {
        start: async () => {},
        destroy: () => {},
        isStarted: () => true,
        setVmAdapter: () => {},
        getTagCodeState: () => ({}),
        getTagReleaseStatus: () => ({}),
      };
    },
    onProtocolMismatch: (info) => mismatches.push(info),
  });

  await mgr.init();
  // Safe no-op before p2pHost is created
  assert.equal(mgr.notifyViewersReload("before-live"), undefined);

  const adapterMismatches = [];
  mgr.setCodeSyncVmAdapter({
    onProtocolMismatch: (info) => adapterMismatches.push(info),
  });

  // Trigger code sync engine construction via manager internals (createCluster + bind is covered by WS mock)
  const rec = await mgr.createCluster({ name: "Test", variant: "blue", label: "node-1" });
  assert.ok(rec.clusterId);
  assert.equal(typeof mgr.notifyViewersReload, "function");

  // Directly verify manager_adapters ensures onProtocolMismatch reaches BOTH vmAdapter and manager callback
  const { createManagerAdapters } = await import("../../public/__phx/cluster/manager_adapters.js");
  const fakeAdapters = createManagerAdapters({
    vault: store,
    createP2pHost: () => ({
      startClusterNodeMode: () => {},
      stop: () => {},
      getState: () => ({ viewerCount: 0, activePeers: [], pendingPeers: [] }),
      notifyViewersReload: (reason) => {
        reloads.push(reason);
        return true;
      },
    }),
    createClusterMesh: () => ({
      start: () => {},
      stop: () => {},
      syncTopology: () => {},
      isActiveFor: () => false,
      getStatus: () => ({ active: false }),
      setTagCodeFrameHandler: () => {},
      setCodeSyncPeerHandlers: () => {},
    }),
    createCodeSyncEngine: (opts) => {
      capturedSyncOpts = opts;
      return {
        start: async () => {},
        destroy: () => {},
        isStarted: () => true,
        setVmAdapter: () => {},
        getTagCodeState: () => ({}),
        getTagReleaseStatus: () => ({}),
      };
    },
    getApprovalMode: () => "open",
    getActiveClusterId: () => rec.clusterId,
    getConnectionState: () => "connected",
    getCachedClusters: () => [rec],
    getActiveRecordCached: () => rec,
    refreshClustersCache: async () => [rec],
    sendClusterWs: () => true,
    onLastViewerLeft: () => {},
    onProtocolMismatch: (info) => mismatches.push(info),
    emitState: () => {},
    log: () => {},
  });

  fakeAdapters.setCodeSyncVmAdapter({
    onProtocolMismatch: (info) => adapterMismatches.push(info),
  });
  fakeAdapters.bindLiveRuntimeOnReady({
    record: rec,
    clusterId: rec.clusterId,
    iceServers: [],
    liveNodes: [],
    readyCanServeWeb: true,
    shareUrl: "https://live.phx.page/c/" + rec.clusterId,
    approvalMode: "open",
    sendSignal: () => true,
  });

  assert.equal(fakeAdapters.notifyViewersReload("file-saved"), true);
  assert.deepEqual(reloads, ["file-saved"]);

  assert.equal(typeof capturedSyncOpts?.onProtocolMismatch, "function");
  capturedSyncOpts.onProtocolMismatch({ peerId: "n2", message: "Cluster peer is running a newer sync version, reload this tab" });
  assert.equal(adapterMismatches.length, 1);
  assert.equal(mismatches.length, 1);
  fakeAdapters.stopRuntime();
  mgr.destroy();
});

test("A2.10 Static audit enforces <= 650 LOC ceiling on all owned __phx modules and zero banned punctuation", () => {
  const ownedPhxFiles = [
    "public/__phx/p2p/peer_session.js",
    "public/__phx/p2p/host_gateway.js",
    "public/__phx/cluster/manager_adapters.js",
    "public/__phx/cluster/manager_core.js",
    "public/__phx/share/viewer_channel.js",
    "public/__phx/share/sw_bridge.js",
    "public/__phx/share/viewer_shell.js",
    "public/__phx/ide/vm/vm_file_ops.js",
    "public/__phx/ide/share/cluster_code_sync_adapter.js",
  ];
  for (const rel of ownedPhxFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const lines = src.split("\n").length - (src.endsWith("\n") ? 1 : 0);
    assert.ok(lines <= 650, `${rel} exceeded 650 LOC ceiling (${lines} LOC)`);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `Banned punctuation found in ${rel}`);
  }
  const protoSrc = fs.readFileSync(path.join(ROOT, "public/p2p_protocol.js"), "utf8");
  assert.equal(BANNED_PUNCT_RE.test(protoSrc), false, "Banned punctuation found in public/p2p_protocol.js");
});
