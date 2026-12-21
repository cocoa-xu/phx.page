import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import shareWorker from "../share-worker.js";
import stagingWorker from "../staging-worker.js";
import {
  computeClusterViewerKnockToken,
  createP2pViewerClient,
  getOrCreateClusterViewerSeed,
  sanitizeGuestTitle,
} from "../../../public/share_viewer.js";
import { sha512Hex } from "../../../public/cluster_crypto.js";
import {
  MSG,
  computeAuthProof,
  decodeFrame,
  decodeJsonPayload,
  encodeJsonFrames,
} from "../../../public/p2p_protocol.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function createMockAssets(files) {
  const fetchedUrls = [];
  return {
    fetchedUrls,
    async fetch(req) {
      const url = new URL(req.url);
      fetchedUrls.push(url.pathname);
      const entry = files[url.pathname];
      if (!entry) return new Response("Not Found", { status: 404 });
      return new Response(entry.body, {
        status: 200,
        headers: { "Content-Type": entry.contentType },
      });
    },
  };
}

function createEnv() {
  return {
    ASSETS: createMockAssets({
      "/share.html": {
        body: "<!doctype html><title>phx.page | Live Preview</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/terms.html": {
        body: "<!doctype html><title>phx.page | Terms &amp; Disclaimer</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/share_viewer.js": {
        body: "console.log('viewer');",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
  };
}

test("serves /s/<roomId> and / with 200 OK from /share.html without redirecting", async () => {
  const env = createEnv();

  const cleanUrlRes = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/s/room_abc123456789"),
    env
  );
  assert.equal(cleanUrlRes.status, 200);
  assert.equal(cleanUrlRes.headers.get("Location"), null);
  assert.equal(cleanUrlRes.headers.get("Content-Type"), "text/html; charset=utf-8");
  assert.equal(cleanUrlRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(cleanUrlRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(cleanUrlRes.headers.get("Cache-Control"), "no-cache");
  assert.match(await cleanUrlRes.text(), /phx\.page \| Live Preview/);
  assert.equal(env.ASSETS.fetchedUrls.at(-1), "/share.html");

  const rootRes = await shareWorker.fetch(new Request("https://live-staging.phx.page/"), env);
  assert.equal(rootRes.status, 200);
  assert.equal(rootRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
});

test("blocks unbridged ?__vm and /__vm/* with 503 no-store", async () => {
  const env = createEnv();
  const res1 = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/?__vm=4000&__host=abc"),
    env
  );
  assert.equal(res1.status, 503);
  assert.equal(res1.headers.get("Cache-Control"), "no-store");
  assert.equal(res1.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const res2 = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/__vm/4000/"),
    env
  );
  assert.equal(res2.status, 503);
});

test("forwards static assets, returns 404 on invalid /s/ short IDs, and 405 on POST", async () => {
  const env = createEnv();

  const jsRes = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/share_viewer.js"),
    env
  );
  assert.equal(jsRes.status, 200);
  assert.equal(jsRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.match(await jsRes.text(), /viewer/);

  const badRoom = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/s/short"),
    env
  );
  assert.equal(badRoom.status, 404);
  assert.equal(badRoom.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const postRes = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/s/room_abc123456789", { method: "POST" }),
    env
  );
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
});

test("staging-worker.js guards /?__vm, /index.html?__vm, and /__vm/* with 503 no-store, and forwards /", async () => {
  const env = {
    ASSETS: createMockAssets({
      "/": {
        body: "<!doctype html><title>phx.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/index.html": {
        body: "<!doctype html><title>phx.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/app.js": {
        body: "console.log('ide');",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
  };

  for (const blockedUrl of [
    "https://staging.phx.page/?__vm=4000",
    "https://staging.phx.page/index.html?__vm=4007",
    "https://staging.phx.page/__vm/4000/test",
  ]) {
    const res = await stagingWorker.fetch(new Request(blockedUrl), env);
    assert.equal(res.status, 503, `Expected 503 for ${blockedUrl}`);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
  assert.equal(env.ASSETS.fetchedUrls.length, 0);

  const headBlocked = await stagingWorker.fetch(
    new Request("https://staging.phx.page/?__vm=4000", { method: "HEAD" }),
    env
  );
  assert.equal(headBlocked.status, 503);
  assert.equal(headBlocked.headers.get("Cache-Control"), "no-store");
  assert.equal(await headBlocked.text(), "");

  const rootRes = await stagingWorker.fetch(new Request("https://staging.phx.page/"), env);
  assert.equal(rootRes.status, 200);
  assert.match(await rootRes.text(), /phx\.page/);
  assert.equal(env.ASSETS.fetchedUrls.at(-1), "/");

  const jsRes = await stagingWorker.fetch(new Request("https://staging.phx.page/app.js"), env);
  assert.equal(jsRes.status, 200);
  assert.match(await jsRes.text(), /ide/);
});

test("share-worker.js serves /terms, /terms/, and /terms.html with 200 OK and security headers", async () => {
  const env = createEnv();

  for (const path of ["/terms", "/terms/", "/terms.html"]) {
    const res = await shareWorker.fetch(new Request(`https://live-staging.phx.page${path}`), env);
    assert.equal(res.status, 200, `Expected 200 for ${path}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(res.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
    assert.match(await res.text(), /Terms &amp; Disclaimer/);
    assert.equal(env.ASSETS.fetchedUrls.at(-1), "/terms.html");
  }

  const headRes = await shareWorker.fetch(
    new Request("https://live-staging.phx.page/terms", { method: "HEAD" }),
    env
  );
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), "");
});

test("staging-worker.js serves /terms and /terms.html with 200 OK under both /terms.html and /terms asset layouts", async () => {
  const htmlOnlyEnv = {
    ASSETS: createMockAssets({
      "/terms.html": {
        body: "<!doctype html><title>phx.page | Terms &amp; Disclaimer</title>",
        contentType: "text/html; charset=utf-8",
      },
    }),
  };

  for (const path of ["/terms", "/terms/", "/terms.html"]) {
    const res = await stagingWorker.fetch(new Request(`https://staging.phx.page${path}`), htmlOnlyEnv);
    assert.equal(res.status, 200, `Expected 200 for ${path}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
    assert.equal(res.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
    assert.match(await res.text(), /Terms &amp; Disclaimer/);
  }

  const cfAutoSlashEnv = {
    ASSETS: createMockAssets({
      "/terms": {
        body: "<!doctype html><title>phx.page | Terms &amp; Disclaimer</title>",
        contentType: "text/html; charset=utf-8",
      },
    }),
  };

  const autoRes = await stagingWorker.fetch(new Request("https://staging.phx.page/terms"), cfAutoSlashEnv);
  assert.equal(autoRes.status, 200);
  assert.equal(cfAutoSlashEnv.ASSETS.fetchedUrls.length, 1);
  assert.equal(cfAutoSlashEnv.ASSETS.fetchedUrls[0], "/terms");

  const headRes = await stagingWorker.fetch(
    new Request("https://staging.phx.page/terms", { method: "HEAD" }),
    cfAutoSlashEnv
  );
  assert.equal(headRes.status, 200);
  assert.equal(await headRes.text(), "");

  const postRes = await stagingWorker.fetch(
    new Request("https://staging.phx.page/terms", { method: "POST" }),
    cfAutoSlashEnv
  );
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
});

test("sanitizeGuestTitle strips control/bidi chars, avoids double prefix, and preserves surrogate pairs", () => {
  assert.equal(sanitizeGuestTitle(""), "");
  assert.equal(sanitizeGuestTitle(null), "");
  assert.equal(sanitizeGuestTitle("  Counter   App  "), "Counter App");
  assert.equal(
    sanitizeGuestTitle("Bank\u0000\u0007\u001F\u007F\u009F\u202E\u2066\u2069\u200E\u200F\u061C Login"),
    "Bank Login"
  );
  assert.equal(sanitizeGuestTitle("Hello\n\t  Phoenix"), "Hello Phoenix");
  assert.equal(sanitizeGuestTitle("phx.page | Counter"), "Counter");
  assert.equal(sanitizeGuestTitle("PHX.PAGE | phx.page · My App"), "My App");
  assert.equal(sanitizeGuestTitle("phx.page - Demo"), "Demo");
  assert.equal(sanitizeGuestTitle("phx.page"), "");
  assert.equal(sanitizeGuestTitle("phx.page |   "), "");

  // 71 ASCII chars + 2-code-unit emoji = 72 codepoints total (must NOT split the emoji)
  const emojiTitle = `${"a".repeat(71)}🔥EXTRA`;
  const capped = sanitizeGuestTitle(emojiTitle);
  assert.equal(Array.from(capped).length, 72);
  assert.equal(capped, `${"a".repeat(71)}🔥`);
});

test("staging-worker.js with ALLOW_INDEXING=1 omits X-Robots-Tag on prod pages while keeping 503 guard noindex", async () => {
  const prodEnv = {
    ALLOW_INDEXING: "1",
    ASSETS: createMockAssets({
      "/": { body: "<!doctype html><title>phx.page</title>", contentType: "text/html; charset=utf-8" },
      "/terms": { body: "<!doctype html><title>Terms</title>", contentType: "text/html; charset=utf-8" },
    }),
  };

  const homeRes = await stagingWorker.fetch(new Request("https://phx.page/"), prodEnv);
  assert.equal(homeRes.status, 200);
  assert.equal(homeRes.headers.get("X-Robots-Tag"), null);
  assert.equal(homeRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(homeRes.headers.get("X-Frame-Options"), "SAMEORIGIN");

  const termsRes = await stagingWorker.fetch(new Request("https://phx.page/terms"), prodEnv);
  assert.equal(termsRes.status, 200);
  assert.equal(termsRes.headers.get("X-Robots-Tag"), null);
  assert.equal(termsRes.headers.get("Cross-Origin-Opener-Policy"), "same-origin");

  const vmGuardRes = await stagingWorker.fetch(new Request("https://phx.page/?__vm=4000"), prodEnv);
  assert.equal(vmGuardRes.status, 503);
  assert.equal(vmGuardRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
});

test("staging-worker.js and share-worker.js 301 redirect plain HTTP to HTTPS and emit HSTS", async () => {
  const prodEnv = {
    ALLOW_INDEXING: "1",
    ASSETS: createMockAssets({
      "/": { body: "<!doctype html><title>phx.page</title>", contentType: "text/html; charset=utf-8" },
    }),
  };
  const httpSite = await stagingWorker.fetch(new Request("http://phx.page/?repo=elixir-lang/elixir"), prodEnv);
  assert.equal(httpSite.status, 301);
  assert.equal(httpSite.headers.get("Location"), "https://phx.page/?repo=elixir-lang/elixir");
  assert.match(httpSite.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);

  const httpsSite = await stagingWorker.fetch(new Request("https://phx.page/"), prodEnv);
  assert.equal(httpsSite.status, 200);
  assert.match(httpsSite.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);

  const shareEnv = createEnv();
  const httpShare = await shareWorker.fetch(new Request("http://live.phx.page/s/room_abc123456789"), shareEnv);
  assert.equal(httpShare.status, 301);
  assert.equal(httpShare.headers.get("Location"), "https://live.phx.page/s/room_abc123456789");
  assert.match(httpShare.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);
});

test("share-worker.js serves /c/<26-char-clusterId> and <26-char-clusterId>.phx.live/ with 200 OK and rejects malformed /c/ paths with 404", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const env = {
    ASSETS: createMockAssets({
      "/share.html": {
        body: "<!doctype html><title>phx.page | Live Preview</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/share_viewer.js": {
        body: "console.log('viewer');",
        contentType: "application/javascript; charset=utf-8",
      },
      "/vendor/pqc_core.min.mjs": {
        body: "export const ok = true;",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
  };

  // Path-mode cluster URLs (with and without trailing slash)
  for (const url of [
    `https://live-staging.phx.page/c/${VALID_CLUSTER_ID}`,
    `https://live-staging.phx.page/c/${VALID_CLUSTER_ID}/`,
  ]) {
    const res = await shareWorker.fetch(new Request(url), env);
    assert.equal(res.status, 200, `Expected 200 for ${url}`);
    assert.equal(res.headers.get("Location"), null);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.match(await res.text(), /phx\.page \| Live Preview/);
    assert.equal(env.ASSETS.fetchedUrls.at(-1), "/share.html");
  }

  // Subdomain-mode cluster URL (<clusterId>.phx.live/)
  const subRes = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER_ID}.phx.live/`), env);
  assert.equal(subRes.status, 200);
  assert.equal(subRes.headers.get("Content-Type"), "text/html; charset=utf-8");
  assert.equal(subRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(subRes.headers.get("X-Content-Type-Options"), "nosniff");
  assert.match(await subRes.text(), /phx\.page \| Live Preview/);
  assert.equal(env.ASSETS.fetchedUrls.at(-1), "/share.html");

  // Static assets on cluster subdomain still resolve cleanly
  const subAsset = await shareWorker.fetch(
    new Request(`https://${VALID_CLUSTER_ID}.phx.live/vendor/pqc_core.min.mjs`),
    env
  );
  assert.equal(subAsset.status, 200);
  assert.match(await subAsset.text(), /export const ok = true/);

  // Malformed /c/ paths MUST return 404
  for (const badPath of [
    "/c/INVALID",
    "/c/short",
    "/c/ABCDEF234567ABCDEF234567AB",
    "/c/abcdef234567abcdef23456789",
    `/c/${VALID_CLUSTER_ID}extra`,
  ]) {
    const badRes = await shareWorker.fetch(new Request(`https://live-staging.phx.page${badPath}`), env);
    assert.equal(badRes.status, 404, `Expected 404 for ${badPath}`);
    assert.equal(badRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
});

test("createP2pViewerClient cluster mode sends ZK knockToken, persists sticky viewerSeedHex, targets activeTargetNodeId, and auto-recovers on cluster-host-failover", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const VIEWER_KEY = "cluster_viewer_secret_key_0123456789abcdef";
  const NODE_BLUE = "aaaa222233334444";
  const NODE_GREEN = "bbbb222233334444";
  const FAKE_SDP =
    "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" +
    "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\n";

  // Mock sessionStorage
  const storeMap = new Map();
  const mockStorage = {
    get length() { return storeMap.size; },
    key(i) { return Array.from(storeMap.keys())[i] ?? null; },
    getItem(k) { return storeMap.has(k) ? storeMap.get(k) : null; },
    setItem(k, v) { storeMap.set(k, String(v)); },
    removeItem(k) { storeMap.delete(k); },
  };

  // Seed persistence check
  const seed1 = getOrCreateClusterViewerSeed(VALID_CLUSTER_ID, mockStorage);
  assert.match(seed1, /^[0-9a-f]{64}$/);
  assert.equal(mockStorage.getItem(`phx_cluster_seed_${VALID_CLUSTER_ID}`), seed1);
  assert.equal(getOrCreateClusterViewerSeed(VALID_CLUSTER_ID, mockStorage), seed1);

  const pcInstances = [];
  class MockPc {
    constructor(cfg) {
      this.cfg = cfg;
      this.localDescription = null;
      this.remoteDescription = null;
      this.closed = false;
      pcInstances.push(this);
    }
    async setRemoteDescription(desc) { this.remoteDescription = desc; }
    async createAnswer() { return { type: "answer", sdp: FAKE_SDP }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async addIceCandidate() {}
    close() { this.closed = true; }
  }

  const wsInstances = [];
  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      this.closed = false;
      wsInstances.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      this.sent.push(JSON.parse(String(raw)));
    }
    close() {
      if (this.closed) return;
      this.closed = true;
      this.readyState = 3;
      this.onclose?.();
    }
  }

  const states = [];
  const targets = [];
  const failovers = [];
  const client = createP2pViewerClient({
    mode: "cluster",
    clusterId: VALID_CLUSTER_ID,
    secret: VIEWER_KEY,
    requestedVariant: "blue",
    signalUrl: "wss://signal-staging.phx.page/__signal",
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
    storage: mockStorage,
    failoverReconnectDelayMs: 10,
    onStateChange: (st) => states.push(st),
    onClusterTarget: (t) => targets.push(t),
    onClusterFailover: (f) => failovers.push(f),
  });

  const connPromise = client.connect().catch(() => {});
  await new Promise((r) => setTimeout(r, 15));

  assert.equal(wsInstances.length, 1);
  const ws1 = wsInstances[0];
  assert.equal(ws1.url, `wss://signal-staging.phx.page/__signal?cluster=${VALID_CLUSTER_ID}&role=viewer`);

  const join1 = ws1.sent.find((m) => m.type === "cluster-viewer-join");
  assert.ok(join1, "Must send cluster-viewer-join");
  assert.equal(join1.knockToken, computeClusterViewerKnockToken(VALID_CLUSTER_ID, VIEWER_KEY));
  assert.equal(join1.knockToken, sha512Hex(`phx-cluster-knock-token-v1:${VALID_CLUSTER_ID}:${VIEWER_KEY}`));
  assert.equal(JSON.stringify(join1).includes(VIEWER_KEY), false, "Raw viewerKey must NEVER touch signaling");
  assert.equal(join1.viewerSeedHex, seed1);
  assert.equal(join1.requestedVariant, "blue");

  // Server assigns NODE_BLUE
  ws1.onmessage({
    data: JSON.stringify({
      type: "cluster-joined",
      peerId: "p_test1",
      clusterId: VALID_CLUSTER_ID,
      targetNodeId: NODE_BLUE,
      variant: "blue",
      label: "web-blue-1",
    }),
  });
  assert.equal(targets.at(-1).targetNodeId, NODE_BLUE);
  assert.equal(targets.at(-1).variant, "blue");

  // Signal from wrong node is ignored
  ws1.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: NODE_GREEN,
      payload: { type: "offer", sdp: FAKE_SDP },
    }),
  });
  assert.equal(pcInstances.length, 0);

  // Offer from assigned NODE_BLUE creates PC and replies with target: NODE_BLUE
  ws1.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: NODE_BLUE,
      payload: { type: "offer", sdp: FAKE_SDP },
    }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pcInstances.length, 1);
  assert.equal(
    ws1.sent.some((m) => m.type === "signal" && m.target === NODE_BLUE && m.payload?.type === "answer"),
    true,
    "Viewer must send WebRTC answer with target: activeTargetNodeId"
  );

  // Trigger cluster-host-failover -> tears down old PC, sets reconnecting status, and opens fresh signaling WS
  ws1.onmessage({
    data: JSON.stringify({
      type: "cluster-host-failover",
      clusterId: VALID_CLUSTER_ID,
      failedNodeId: NODE_BLUE,
      reason: "node-offline",
      remainingWebNodes: 1,
    }),
  });
  assert.equal(pcInstances[0].closed, true);
  assert.equal(failovers.length, 1);
  assert.equal(failovers[0].failedNodeId, NODE_BLUE);
  assert.equal(states.some((s) => s.state === "reconnecting" && s.error === "Reconnecting to healthy node..."), true);

  // Wait for automatic reconnect to second WS
  await new Promise((r) => setTimeout(r, 35));
  assert.equal(wsInstances.length, 2, "Must automatically reopen signaling on failover");
  const ws2 = wsInstances[1];
  const join2 = ws2.sent.find((m) => m.type === "cluster-viewer-join");
  assert.equal(join2?.viewerSeedHex, seed1, "Failover reconnect must preserve sticky viewerSeedHex");

  // Second WS assigns NODE_GREEN and exchanges offer/answer targeting NODE_GREEN
  ws2.onmessage({
    data: JSON.stringify({
      type: "cluster-joined",
      peerId: "p_test2",
      clusterId: VALID_CLUSTER_ID,
      targetNodeId: NODE_GREEN,
      variant: "green",
      label: "web-green-1",
    }),
  });
  ws2.onmessage({
    data: JSON.stringify({
      type: "signal",
      from: NODE_GREEN,
      payload: { type: "offer", sdp: FAKE_SDP },
    }),
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(pcInstances.length, 2);
  assert.equal(
    ws2.sent.some((m) => m.type === "signal" && m.target === NODE_GREEN && m.payload?.type === "answer"),
    true,
    "Failover viewer must target new surviving node"
  );

  client.disconnect("Test done");
  await connPromise;
});

test("BLOCKER-1 sw.js isShareShellPath enables /c/<clusterId> host bridging and blocks nested nav and redirects to /s/* and /c/* (including percent-encoded)", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const VALID_ROOM_ID = "room_abc123456789";
  const swPath = path.resolve(__dirname, "../../../public/sw.js");
  const swSource = fs.readFileSync(swPath, "utf8");

  const listeners = new Map();
  const sandbox = {
    self: {
      location: { origin: "https://live-staging.phx.page" },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      skipWaiting() {},
      clients: {
        claim: async () => {},
        matchAll: async () => [],
        get: async () => null,
      },
    },
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    MessageChannel,
    Map,
    Set,
    console,
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(swSource, sandbox, { filename: "sw.js" });

  // 1. isShareShellPath unit checks
  assert.equal(sandbox.isShareShellPath(`/c/${VALID_CLUSTER_ID}`), true);
  assert.equal(sandbox.isShareShellPath(`/c/${VALID_CLUSTER_ID}/`), true);
  assert.equal(sandbox.isShareShellPath(`/s/${VALID_ROOM_ID}`), true);
  assert.equal(sandbox.isShareShellPath("/c/INVALID"), false);
  assert.equal(sandbox.isShareShellPath(`/%63/${VALID_CLUSTER_ID}`, { failClosed: true }), true);
  assert.equal(sandbox.isShareShellPath(`/%2563/${VALID_CLUSTER_ID}`, { failClosed: true }), true);
  assert.equal(sandbox.isShareShellPath(`/%73/${VALID_ROOM_ID}`, { failClosed: true }), true);
  assert.equal(sandbox.isShareShellPath(`//c/${VALID_CLUSTER_ID}`, { failClosed: true }), true);
  assert.equal(sandbox.isShareShellPath("/c/%ZZ", { failClosed: true }), true);
  assert.equal(sandbox.isShareShellPath("/c/%ZZ", { failClosed: false }), false);

  // 2. isEligibleHostClient accepts /c/<clusterId> and /s/<roomId> top-level windows (fixes 503!)
  assert.equal(
    sandbox.isEligibleHostClient({
      id: "win-cluster",
      type: "window",
      frameType: "top-level",
      url: `https://live-staging.phx.page/c/${VALID_CLUSTER_ID}`,
    }),
    true
  );
  assert.equal(
    sandbox.isEligibleHostClient({
      id: "win-room",
      type: "window",
      frameType: "top-level",
      url: `https://live-staging.phx.page/s/${VALID_ROOM_ID}`,
    }),
    true
  );
  assert.equal(
    sandbox.isEligibleHostClient({
      id: "win-invalid",
      type: "window",
      frameType: "top-level",
      url: "https://live-staging.phx.page/c/INVALID",
    }),
    false
  );

  // 3. fetch listener blocks nested iframe navs to /c/*, /s/*, and encoded variants with 403
  const onFetch = listeners.get("fetch");
  assert.equal(typeof onFetch, "function");
  for (const blockedPath of [
    `/c/${VALID_CLUSTER_ID}`,
    `/s/${VALID_ROOM_ID}`,
    `/%63/${VALID_CLUSTER_ID}`,
    `/%73/${VALID_ROOM_ID}`,
    `/%2563/${VALID_CLUSTER_ID}`,
    `//c/${VALID_CLUSTER_ID}`,
  ]) {
    let responded = null;
    onFetch({
      request: {
        url: `https://live-staging.phx.page${blockedPath}`,
        mode: "navigate",
        destination: "iframe",
      },
      respondWith(p) {
        responded = p;
      },
    });
    assert.ok(responded, `Expected 403 response for nested nav to ${blockedPath}`);
    const res = await responded;
    assert.equal(res.status, 403, `Expected 403 for nested nav to ${blockedPath}`);
  }

  // 4. Top-level document navigation to /c/<clusterId> passes through cleanly (does not hijack)
  let topLevelResponded = null;
  onFetch({
    request: {
      url: `https://live-staging.phx.page/c/${VALID_CLUSTER_ID}`,
      mode: "navigate",
      destination: "document",
    },
    respondWith(p) {
      topLevelResponded = p;
    },
  });
  assert.equal(topLevelResponded, null, "Top-level nav to /c/<clusterId> must pass through cleanly");

  // 5. Static check that proxyToGuest redirect guard checks isShareShellPath with failClosed: true
  assert.match(swSource, /isShareShellPath\s*\(\s*safePathname\s*,\s*\{\s*failClosed:\s*true\s*\}\s*\)/);
});

test("CLAUDE-5/7 & MEDIUM-3 share_viewer.js supports host-offline backoff recovery, approval-denied failover, background WS reattach, and immediate key-rotation teardown", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const VIEWER_KEY = "cluster_viewer_secret_key_0123456789abcdef";
  const NODE_A = "aaaa222233334444";
  const NODE_B = "bbbb222233334444";
  const DTLS_FP = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
  const FAKE_SDP =
    `v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 ${DTLS_FP}\r\n`;

  const wsList = [];
  class MockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      this.closed = false;
      wsList.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(raw) {
      this.sent.push(JSON.parse(String(raw)));
    }
    close(code = 1000, reason = "") {
      if (this.closed) return;
      this.closed = true;
      this.readyState = 3;
      this.onclose?.({ code, reason });
    }
    simulateDrop(code = 1006, reason = "") {
      if (this.closed) return;
      this.closed = true;
      this.readyState = 3;
      this.onclose?.({ code, reason });
    }
  }

  const pcList = [];
  class MockDc {
    constructor(label) {
      this.label = label;
      this.readyState = "open";
      this.sent = [];
      this.closed = false;
    }
    send(bytes) {
      this.sent.push(bytes);
    }
    close() {
      if (this.closed) return;
      this.closed = true;
      this.readyState = "closed";
      this.onclose?.();
    }
  }
  class MockPc {
    constructor() {
      this.localDescription = null;
      this.remoteDescription = null;
      this.closed = false;
      this.ctrlDc = null;
      this.httpDc = null;
      pcList.push(this);
    }
    async setRemoteDescription(desc) { this.remoteDescription = desc; }
    async createAnswer() { return { type: "answer", sdp: FAKE_SDP }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async addIceCandidate() {}
    close() { this.closed = true; }
    openChannels() {
      this.ctrlDc = new MockDc("ctrl");
      this.httpDc = new MockDc("http");
      this.ondatachannel?.({ channel: this.ctrlDc });
      this.ondatachannel?.({ channel: this.httpDc });
    }
  }

  const client = createP2pViewerClient({
    mode: "cluster",
    clusterId: VALID_CLUSTER_ID,
    secret: VIEWER_KEY,
    signalUrl: "wss://signal-staging.phx.page/__signal",
    WebSocketImpl: MockWs,
    RTCPeerConnectionImpl: MockPc,
    failoverReconnectDelayMs: 10,
    failoverZeroNodesDelayMs: 15,
    signalReconnectDelayMs: 15,
  });

  const connPromise = client.connect();
  await new Promise((r) => setTimeout(r, 10));

  // Attempt 1 receives host-offline -> MUST trigger exponential backoff failover instead of dying immediately!
  assert.equal(wsList.length, 1);
  wsList[0].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "No healthy web nodes" }) });
  assert.equal(client.getState().state, "reconnecting");

  // Attempt 2 connects -> NODE_A sends approval-denied -> MUST fail over once to try NODE_B!
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(wsList.length, 2);
  wsList[1].onmessage({
    data: JSON.stringify({
      type: "cluster-joined",
      peerId: "p_a",
      clusterId: VALID_CLUSTER_ID,
      targetNodeId: NODE_A,
      variant: "blue",
      label: "web-a",
    }),
  });
  wsList[1].onmessage({
    data: JSON.stringify({ type: "signal", from: NODE_A, payload: { type: "approval-denied" } }),
  });
  assert.equal(client.getState().state, "reconnecting");

  // Attempt 3 connects to NODE_B and completes full DTLS-bound P2P auth -> becomes LIVE!
  await new Promise((r) => setTimeout(r, 35));
  assert.equal(wsList.length, 3);
  wsList[2].onmessage({
    data: JSON.stringify({
      type: "cluster-joined",
      peerId: "p_b",
      clusterId: VALID_CLUSTER_ID,
      targetNodeId: NODE_B,
      variant: "green",
      label: "web-b",
    }),
  });
  wsList[2].onmessage({
    data: JSON.stringify({ type: "signal", from: NODE_B, payload: { type: "offer", sdp: FAKE_SDP } }),
  });
  await new Promise((r) => setTimeout(r, 15));
  const livePc = pcList.at(-1);
  livePc.openChannels();

  const hostNonce = "a".repeat(64);
  for (const frame of encodeJsonFrames(MSG.AUTH_CHALLENGE, 0, { type: "auth-challenge", hostNonce })) {
    livePc.ctrlDc.onmessage({ data: frame });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(livePc.ctrlDc.sent.length, 1);
  const viewerResp = decodeJsonPayload(decodeFrame(livePc.ctrlDc.sent[0]).payload);
  const hostProof = await computeAuthProof(VIEWER_KEY, {
    roomId: VALID_CLUSTER_ID,
    hostNonce,
    viewerNonce: viewerResp.viewerNonce,
    hostDtlsFp: DTLS_FP,
    viewerDtlsFp: DTLS_FP,
    role: "host",
  });
  for (const frame of encodeJsonFrames(MSG.AUTH_OK, 0, { type: "auth-ok", hostProof })) {
    livePc.ctrlDc.onmessage({ data: frame });
  }
  await connPromise;
  assert.equal(client.getState().state, "live");

  // Drop signaling WS (1006) while WebRTC tunnel is live -> tunnel STAYS live and background WS reattaches!
  wsList[2].simulateDrop(1006, "Network blip");
  assert.equal(client.getState().state, "live", "Transient signaling WS drop must NOT kill live P2P tunnel");

  await new Promise((r) => setTimeout(r, 35));
  assert.equal(wsList.length, 4, "Must open background signaling reattach socket while P2P stays live");
  const reattachJoin = wsList[3].sent.find((m) => m.type === "cluster-viewer-join");
  assert.equal(reattachJoin?.reattach, true);
  assert.equal(reattachJoin?.currentTargetNodeId, NODE_B);
  wsList[3].onmessage({
    data: JSON.stringify({
      type: "cluster-reattached",
      peerId: "p_b2",
      clusterId: VALID_CLUSTER_ID,
      targetNodeId: NODE_B,
      variant: "green",
      label: "web-b",
    }),
  });
  assert.equal(client.getState().state, "live");

  // Viewer key rotation error over reattached signaling WS immediately tears down live P2P tunnel!
  wsList[3].onmessage({
    data: JSON.stringify({
      type: "error",
      code: "viewer_key_rotated",
      message: "Viewer access key rotated",
    }),
  });
  assert.equal(client.getState().state, "error");
  assert.equal(livePc.closed, true);
});

test("share.html keeps manual pinch zoom enabled and sw.js injects touch-only 16px input guard into shared preview HTML", async () => {
  const shareHtmlPath = path.resolve(__dirname, "../../../public/share.html");
  const swPath = path.resolve(__dirname, "../../../public/sw.js");
  const shareHtml = fs.readFileSync(shareHtmlPath, "utf8");
  const swSource = fs.readFileSync(swPath, "utf8");

  assert.match(shareHtml, /<meta\s+name="viewport"\s+content="width=device-width,\s*initial-scale=1\.0"\s*\/>/i);
  assert.equal(/maximum-scale\s*=\s*1|user-scalable\s*=\s*(?:no|0)/i.test(shareHtml), false);

  const listeners = new Map();
  const sandbox = {
    self: {
      location: { origin: "https://live-staging.phx.page" },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      skipWaiting() {},
      clients: {
        claim: async () => {},
        matchAll: async () => [],
        get: async () => null,
      },
    },
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    MessageChannel,
    Map,
    Set,
    console,
    setTimeout,
    clearTimeout,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(swSource, sandbox, { filename: "sw.js" });

  const patched = sandbox.injectWsShim(
    '<!DOCTYPE html><html><head><meta name="viewport" content="width=device-width, initial-scale=1" /><script src="/assets/tailwind.js"></script></head><body><input type="text" class="text-sm" placeholder="Add a task..."></body></html>',
    4000
  );
  assert.ok(patched.includes('<script src="/ws_shim.js" data-target-port="4000"></script>'));
  assert.ok(patched.includes('<style id="phx-mobile-input-guard">'));
  assert.ok(patched.includes("@media (hover: none) and (pointer: coarse)"));
  assert.ok(patched.includes("font-size: max(16px, 1em);"));
  assert.ok(patched.indexOf('<style id="phx-mobile-input-guard">') < patched.indexOf("</head>"));
  assert.equal(/maximum-scale\s*=\s*1|user-scalable\s*=\s*(?:no|0)/i.test(patched), false);

  // Guard is idempotent and never duplicates style block
  const patchedTwice = sandbox.injectWsShim(patched, 4000);
  assert.equal((patchedTwice.match(/id="phx-mobile-input-guard"/g) || []).length, 1);
});
