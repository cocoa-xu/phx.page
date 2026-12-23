import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import shareWorker, { isAbuseBlocked, isClusterSubdomainHost } from "../share-worker.js";
import stagingWorker from "../site-worker.js";
import {
  computeClusterViewerKnockToken,
  createP2pViewerClient,
  getOrCreateClusterViewerSeed,
  sanitizeGuestTitle,
} from "../../../public/share_viewer.js";
import {
  base64UrlToBytes,
  generateClusterRoot,
  generateNodeIdentity,
  sha512Hex,
  signNodeCertificate,
  signViewerHostAuth,
} from "../../../public/cluster_crypto.js";
import { createP2pHost } from "../../../public/p2p_host.js";
import {
  MSG,
  MAX_VIEWERS_PER_ROOM,
  computeAuthProof,
  decodeFrame,
  decodeJsonPayload,
  encodeChunkedFrames,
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
  assert.equal(postRes.headers.get("Cache-Control"), "no-store");
});

test("staging-worker.js returns clean 304 Not Modified on conditional /terms, /privacy, and /abuse", async () => {
  const fetchedPaths = [];
  const cfConditionalAssets = {
    async fetch(req) {
      const url = new URL(req.url);
      fetchedPaths.push(url.pathname);
      if (url.pathname === "/terms.html") {
        // Mirror Cloudflare Assets auto-trailing-slash 307 redirect
        return new Response(null, {
          status: 307,
          headers: { Location: "/terms" },
        });
      }
      if (url.pathname === "/terms") {
        if (req.headers.get("If-None-Match") === '"terms-v1"') {
          return new Response(null, {
            status: 304,
            headers: { ETag: '"terms-v1"' },
          });
        }
        return new Response("<!doctype html><title>Terms</title>", {
          status: 200,
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            ETag: '"terms-v1"',
          },
        });
      }
      return new Response("Not Found", { status: 404 });
    },
  };

  const prodEnv = { ALLOW_INDEXING: "1", ASSETS: cfConditionalAssets };
  for (const policyPath of ["/terms", "/privacy", "/abuse"]) {
    fetchedPaths.length = 0;
    const condRes = await stagingWorker.fetch(
      new Request(`https://phx.page${policyPath}`, {
        headers: { "If-None-Match": '"terms-v1"' },
      }),
      prodEnv
    );
    assert.equal(condRes.status, 304, `Expected 304 for conditional ${policyPath}`);
    assert.equal(condRes.headers.get("ETag"), '"terms-v1"');
    assert.equal(condRes.headers.get("Cache-Control"), "no-cache");
    assert.equal(condRes.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(condRes.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
    assert.equal(condRes.headers.get("X-Robots-Tag"), null);
    assert.equal(await condRes.text(), "");
    assert.deepEqual(fetchedPaths, ["/terms"], `Must not fall back to /terms.html on 304 for ${policyPath}`);

    const postPolicy = await stagingWorker.fetch(
      new Request(`https://phx.page${policyPath}`, { method: "POST" }),
      prodEnv
    );
    assert.equal(postPolicy.status, 405);
    assert.equal(postPolicy.headers.get("Cache-Control"), "no-store");
  }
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

test("share_viewer.js supports host-offline backoff recovery, approval-denied failover, background WS reattach, and immediate key-rotation teardown", async () => {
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

  const connPromise1 = client.connect().catch(() => {});
  await new Promise((r) => setTimeout(r, 10));

  // Attempt 1 receives host-offline (no-nodes) while !everLive -> settles immediately to offline
  assert.equal(wsList.length, 1);
  wsList[0].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "no-nodes" }) });
  await connPromise1;
  assert.equal(client.getState().state, "offline");
  assert.equal(client.getState().reason, "no-nodes");

  // Reconnect fresh -> Attempt 1 joins NODE_A -> NODE_A sends approval-denied (capacity) -> fails over once to NODE_B
  const connPromise = client.connect();
  await new Promise((r) => setTimeout(r, 10));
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
    data: JSON.stringify({
      type: "signal",
      from: NODE_A,
      payload: { type: "approval-denied", reason: "capacity" },
    }),
  });
  assert.equal(client.getState().state, "reconnecting");

  // Attempt 2 connects to NODE_B and completes full DTLS-bound P2P auth -> becomes LIVE!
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

  // Verify share_viewer.js strips Set-Cookie headers including mixed-case and whitespace-padded names
  const httpResPromise = client.httpRequest({ method: "GET", path: "/cookie-check" });
  await new Promise((r) => setTimeout(r, 10));
  const sentReqFrame = decodeFrame(livePc.httpDc.sent.at(-1));
  const reqStreamId = sentReqFrame.streamId;
  for (const frame of encodeJsonFrames(MSG.HTTP_RES_HEAD, reqStreamId, {
    status: 200,
    statusText: "OK",
    headers: [
      ["Content-Type", "text/plain; charset=utf-8"],
      ["Set-Cookie", "sid=1; Domain=phx.direct"],
      [" Set-Cookie ", "sid=2; Domain=phx.direct"],
      ["\tSET-COOKIE ", "sid=3; Domain=phx.direct"],
      ["X-Demo", "keep"],
    ],
  })) {
    livePc.httpDc.onmessage({ data: frame });
  }
  for (const frame of encodeChunkedFrames(MSG.HTTP_RES_BODY, reqStreamId, new TextEncoder().encode("ok"))) {
    livePc.httpDc.onmessage({ data: frame });
  }
  const httpRes = await httpResPromise;
  assert.equal(httpRes.status, 200);
  assert.deepEqual(httpRes.headers, [
    ["Content-Type", "text/plain; charset=utf-8"],
    ["X-Demo", "keep"],
  ]);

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

test("share-worker.js enforces phx.direct apex redirects, strict 1-level wildcard subdomains, and retires /c/* on live.phx.page", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const createProdEnv = () => ({
    CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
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
      "/cluster_crypto.js": {
        body: "export const cryptoOk = true;",
        contentType: "application/javascript; charset=utf-8",
      },
      "/sw.js": {
        body: "self.addEventListener('fetch', () => {});",
        contentType: "application/javascript; charset=utf-8",
      },
      "/runtime_config.js": {
        body: "window.__PHX_CONFIG__ = {};",
        contentType: "application/javascript; charset=utf-8",
      },
      "/og-image.png": {
        body: "png",
        contentType: "image/png",
      },
      "/vendor/pqc_core.min.mjs": {
        body: "export const pqc = true;",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
  });

  // 1. Apex phx.direct and www.phx.direct 301 redirect to https://phx.page/ (and /terms -> /terms)
  const apexEnv = createProdEnv();
  for (const [reqUrl, expectedLoc] of [
    ["https://phx.direct/", "https://phx.page/"],
    ["http://phx.direct/", "https://phx.page/"],
    ["https://www.phx.direct/", "https://phx.page/"],
    ["https://phx.direct/share_viewer.js", "https://phx.page/"],
    ["https://phx.direct/terms", "https://phx.page/terms"],
    ["https://phx.direct/terms/", "https://phx.page/terms"],
    ["https://phx.direct/terms.html", "https://phx.page/terms"],
    ["https://www.phx.direct/terms", "https://phx.page/terms"],
  ]) {
    const res = await shareWorker.fetch(new Request(reqUrl), apexEnv);
    assert.equal(res.status, 301, `Expected 301 for ${reqUrl}`);
    assert.equal(res.headers.get("Location"), expectedLoc);
    assert.match(res.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
  assert.equal(apexEnv.ASSETS.fetchedUrls.length, 0, "Apex redirects must never fetch static assets");

  // 2. Valid <26-base32>.phx.direct serves share.html on /, /index.html, /share, /share.html + static viewer assets
  const subEnv = createProdEnv();
  for (const okPath of ["/", "/index.html", "/share", "/share.html"]) {
    const res = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER_ID}.phx.direct${okPath}`), subEnv);
    assert.equal(res.status, 200, `Expected 200 for subdomain path ${okPath}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(res.headers.get("X-Frame-Options"), "SAMEORIGIN");
    assert.match(res.headers.get("Content-Security-Policy") || "", /frame-ancestors 'self'/);
    assert.match(res.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.match(await res.text(), /phx\.page \| Live Preview/);
  }

  // Static viewer assets on valid subdomain
  const viewerJs = await shareWorker.fetch(
    new Request(`https://${VALID_CLUSTER_ID}.phx.direct/share_viewer.js`),
    subEnv
  );
  assert.equal(viewerJs.status, 200);
  assert.equal(viewerJs.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.match(await viewerJs.text(), /viewer/);

  const cryptoJs = await shareWorker.fetch(
    new Request(`https://${VALID_CLUSTER_ID}.phx.direct/cluster_crypto.js`),
    subEnv
  );
  assert.equal(cryptoJs.status, 200);
  assert.match(await cryptoJs.text(), /cryptoOk/);

  const swJs = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER_ID}.phx.direct/sw.js`), subEnv);
  assert.equal(swJs.status, 200);
  assert.equal(swJs.headers.get("Cache-Control"), "no-cache");

  const ogPng = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER_ID}.phx.direct/og-image.png`), subEnv);
  assert.equal(ogPng.status, 200);
  assert.equal(ogPng.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  const termsRes = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER_ID}.phx.direct/terms`), subEnv);
  assert.equal(termsRes.status, 200);
  assert.match(await termsRes.text(), /Terms &amp; Disclaimer/);

  // HTTP -> HTTPS 301 on valid subdomain
  const httpSub = await shareWorker.fetch(new Request(`http://${VALID_CLUSTER_ID}.phx.direct/`), subEnv);
  assert.equal(httpSub.status, 301);
  assert.equal(httpSub.headers.get("Location"), `https://${VALID_CLUSTER_ID}.phx.direct/`);
  assert.match(httpSub.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);

  // Unbridged ?__vm and /__vm/* 503 guard on valid subdomain
  const vmGuard = await shareWorker.fetch(
    new Request(`https://${VALID_CLUSTER_ID}.phx.direct/?__vm=4000&__host=tok12345`),
    subEnv
  );
  assert.equal(vmGuard.status, 503);
  assert.equal(vmGuard.headers.get("Cache-Control"), "no-store");

  // 3. Invalid and multi-level subdomains fail closed with 404 (including static asset paths)
  const badSubEnv = createProdEnv();
  for (const badSubUrl of [
    "https://foo.phx.direct/",
    "https://foo.phx.direct/share_viewer.js",
    "https://a.b.phx.direct/",
    `https://evil.${VALID_CLUSTER_ID}.phx.direct/`,
    `https://${VALID_CLUSTER_ID}.evil.phx.direct/`,
    `https://${VALID_CLUSTER_ID.slice(0, 25)}.phx.direct/`,
    `https://${VALID_CLUSTER_ID}a.phx.direct/`,
    "https://abcdef0189abcdef0189abcdef.phx.direct/",
  ]) {
    const res = await shareWorker.fetch(new Request(badSubUrl), badSubEnv);
    assert.equal(res.status, 404, `Expected 404 for invalid subdomain ${badSubUrl}`);
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
  }
  assert.equal(badSubEnv.ASSETS.fetchedUrls.length, 0, "Invalid subdomains must never fetch static assets");

  // 4. /s/* and /c/* on valid cluster subdomain fail closed with 404
  for (const blockedSubPath of [
    `/s/room_abc123456789`,
    `/s/`,
    `/c/${VALID_CLUSTER_ID}`,
    `/c/${VALID_CLUSTER_ID}/`,
    `/c/`,
  ]) {
    const res = await shareWorker.fetch(
      new Request(`https://${VALID_CLUSTER_ID}.phx.direct${blockedSubPath}`),
      subEnv
    );
    assert.equal(res.status, 404, `Expected 404 for subdomain path ${blockedSubPath}`);
    assert.equal(res.headers.get("Location"), null);
  }

  // 5. Prod retires /c/* on live.phx.page with 404 (NO 301 redirect, NO share.html) while keeping /s/<roomId>
  const liveProdEnv = createProdEnv();
  for (const retiredPath of [`/c/${VALID_CLUSTER_ID}`, `/c/${VALID_CLUSTER_ID}/`, "/c/", "/c"]) {
    const res = await shareWorker.fetch(new Request(`https://live.phx.page${retiredPath}`), liveProdEnv);
    assert.equal(res.status, 404, `Expected 404 for retired live.phx.page path ${retiredPath}`);
    assert.equal(res.headers.get("Location"), null);
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
  assert.equal(liveProdEnv.ASSETS.fetchedUrls.length, 0, "Retired /c/* on live.phx.page must not fetch share.html");

  const liveRoomRes = await shareWorker.fetch(
    new Request("https://live.phx.page/s/room_abc123456789"),
    liveProdEnv
  );
  assert.equal(liveRoomRes.status, 200);
  assert.match(await liveRoomRes.text(), /phx\.page \| Live Preview/);
});

test("sw.js handles Share Viewer at / on <clusterId>.phx.direct, blocks nested / framing, and prevents Set-Cookie Domain tossing", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const SUB_ORIGIN = `https://${VALID_CLUSTER_ID}.phx.direct`;
  const swPath = path.resolve(__dirname, "../../../public/sw.js");
  const swSource = fs.readFileSync(swPath, "utf8");

  const listeners = new Map();
  const clientsById = new Map();
  const forwarded = [];
  const sandbox = {
    self: {
      location: { origin: SUB_ORIGIN },
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      skipWaiting() {},
      clients: {
        claim: async () => {},
        matchAll: async () => Array.from(clientsById.values()),
        get: async (id) => clientsById.get(id) || null,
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
    fetch: async () => new Response("network-fallback", { status: 200 }),
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(swSource, sandbox, { filename: "sw.js" });

  // 1. Subdomain Share Viewer at / is an eligible host client, NOT an IDE OPFS host client
  const shareHost = {
    id: "share-root-1",
    type: "window",
    frameType: "top-level",
    url: `${SUB_ORIGIN}/`,
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        forwarded.push({ port: msg.port, path: msg.path, method: msg.method });
        const replyPort = transfer[0];
        const bodyBuf = new TextEncoder().encode("<html><head><title>App</title></head><body>ok</body></html>").buffer;
        replyPort.postMessage(
          {
            status: 200,
            statusText: "OK",
            headers: [
              ["Content-Type", "text/html; charset=utf-8"],
              ["Set-Cookie", "sid=abc; Domain=phx.direct; Path=/; HttpOnly; SameSite=Lax"],
              ["sEt-CoOkIe", "sid2=def; Domain=phx.direct"],
              [" Set-Cookie ", "sid3=ghi; Domain=phx.direct"],
              ["\tSET-COOKIE\t", "sid4=jkl; Domain=phx.direct"],
              ["X-Demo", "keep"],
            ],
            body: bodyBuf,
          },
          [bodyBuf]
        );
      }
    },
  };
  clientsById.set(shareHost.id, shareHost);
  assert.equal(sandbox.isEligibleHostClient(shareHost), true);
  assert.equal(sandbox.isIdeShellHostClient(shareHost), false);

  // Register host via phx-bridge-register
  const onMessage = listeners.get("message");
  let waitP = null;
  onMessage({
    source: shareHost,
    data: { type: "phx-bridge-register", hostToken: "viewer-host-tok-1" },
    waitUntil(p) { waitP = p; },
  });
  await waitP;

  // 2. #viewer-frame boot at /?__vm=4000&__host=<token> routes to port 4000 and strips Set-Cookie completely
  const onFetch = listeners.get("fetch");
  let frameResP = null;
  onFetch({
    clientId: shareHost.id,
    resultingClientId: "guest-frame-1",
    request: {
      url: `${SUB_ORIGIN}/?__vm=4000&__host=viewer-host-tok-1`,
      method: "GET",
      mode: "navigate",
      destination: "iframe",
      referrer: `${SUB_ORIGIN}/`,
      headers: new Headers(),
    },
    respondWith(p) { frameResP = p; },
    waitUntil() {},
  });
  const frameRes = await frameResP;
  assert.equal(frameRes.status, 200);
  assert.equal(forwarded.length, 1);
  assert.deepEqual(forwarded[0], { port: 4000, path: "/", method: "GET" });
  assert.equal(frameRes.headers.get("Set-Cookie"), null, "sw.js must strip guest Set-Cookie headers completely");
  assert.equal(frameRes.headers.get("X-Demo"), "keep");
  assert.equal(
    Array.from(frameRes.headers.keys()).some((k) => k.trim().toLowerCase() === "set-cookie"),
    false,
    "sw.js must drop padded and mixed-case Set-Cookie headers unconditionally"
  );

  // 3. Dead stripSetCookieDomain helper is removed and isRootPathNormalized collapses dot segments
  assert.equal(typeof sandbox.stripSetCookieDomain, "undefined");
  assert.equal(sandbox.isRootPathNormalized("/.;x/"), true);
  assert.equal(sandbox.isRootPathNormalized("/a/../"), true);
  assert.equal(sandbox.isRootPathNormalized("/a/b"), false);
  assert.equal(sandbox.isRootShellPath("/.;x/"), true);
  assert.equal(sandbox.isRootShellPath("/%2e;x/"), true);
  assert.equal(sandbox.isRootShellPath("/%252e/"), true);
  assert.equal(sandbox.isRootShellPath("/a/%252e%252e/"), true);
  assert.equal(sandbox.isRootShellPath("/a/b"), false);

  // 4. Top-level nav to / passes through cleanly, while unrouted nested iframe nav to / returns 403
  let topResP = null;
  onFetch({
    clientId: "",
    request: {
      url: `${SUB_ORIGIN}/`,
      method: "GET",
      mode: "navigate",
      destination: "document",
      referrer: "",
      headers: new Headers(),
    },
    respondWith(p) { topResP = p; },
  });
  assert.equal(topResP, null, "Top-level navigation to / must pass through to network");

  for (const nestedRootUrl of [
    `${SUB_ORIGIN}/`,
    `${SUB_ORIGIN}//`,
    `${SUB_ORIGIN}/%2f`,
    `${SUB_ORIGIN}/.;x/`,
    `${SUB_ORIGIN}/%2e;x/`,
    `${SUB_ORIGIN}/%252e/`,
    `${SUB_ORIGIN}/a/%252e%252e/`,
  ]) {
    let blockedP = null;
    onFetch({
      clientId: "",
      request: {
        url: nestedRootUrl,
        method: "GET",
        mode: "navigate",
        destination: "iframe",
        referrer: "",
        headers: new Headers(),
      },
      respondWith(p) { blockedP = p; },
    });
    assert.ok(blockedP, `Expected 403 for unrouted nested nav to ${nestedRootUrl}`);
    const res = await blockedP;
    assert.equal(res.status, 403, `Expected 403 for unrouted nested nav to ${nestedRootUrl}`);
  }
});

test("share-worker.js fails closed on trailing-dot FQDN hostnames with 404 and 405 security headers", async () => {
  const VALID_CLUSTER_ID = "abcdef234567abcdef234567ab";
  const VALID_ROOM_ID = "room_abc123456789";
  const createProdEnv = () => ({
    CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
    ASSETS: createMockAssets({
      "/share.html": {
        body: "<!doctype html><title>phx.page | Live Preview</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/share_viewer.js": {
        body: "console.log('viewer');",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
  });

  const assertFullSecurityHeaders = (res, label) => {
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow", label);
    assert.match(res.headers.get("Strict-Transport-Security") || "", /max-age=31536000/, label);
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff", label);
    assert.equal(res.headers.get("X-Frame-Options"), "SAMEORIGIN", label);
    assert.match(res.headers.get("Content-Security-Policy") || "", /frame-ancestors 'self'/, label);
    assert.equal(res.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin", label);
    assert.equal(res.headers.get("Cache-Control"), "no-store", label);
  };

  const trailingDotUrls = [
    "https://evil.phx.direct./share_viewer.js",
    "https://evil.phx.direct./",
    "https://phx.direct./",
    "https://www.phx.direct./",
    "https://a.b.phx.direct./",
    `https://${VALID_CLUSTER_ID}.phx.direct./s/${VALID_ROOM_ID}`,
    `https://${VALID_CLUSTER_ID}.phx.direct./`,
    "http://evil.phx.direct./",
  ];

  const prodEnv = createProdEnv();
  for (const badUrl of trailingDotUrls) {
    const getRes = await shareWorker.fetch(new Request(badUrl, { method: "GET" }), prodEnv);
    assert.equal(getRes.status, 404, `Expected 404 for GET ${badUrl}`);
    assertFullSecurityHeaders(getRes, `GET ${badUrl}`);

    const headRes = await shareWorker.fetch(new Request(badUrl, { method: "HEAD" }), prodEnv);
    assert.equal(headRes.status, 404, `Expected 404 for HEAD ${badUrl}`);
    assertFullSecurityHeaders(headRes, `HEAD ${badUrl}`);

    const postRes = await shareWorker.fetch(new Request(badUrl, { method: "POST" }), prodEnv);
    assert.equal(postRes.status, 405, `Expected 405 for POST ${badUrl}`);
    assert.equal(postRes.headers.get("Allow"), "GET, HEAD");
    assertFullSecurityHeaders(postRes, `POST ${badUrl}`);
  }
  assert.equal(prodEnv.ASSETS.fetchedUrls.length, 0, "Trailing-dot FQDNs must never fetch static assets");

  // Trailing-dot hostnames also fail closed when CLUSTER_SUBDOMAIN_BASE_HOST is unset
  const stagingEnv = createEnv();
  const stagingGet = await shareWorker.fetch(
    new Request("https://live-staging.phx.page./share_viewer.js"),
    stagingEnv
  );
  assert.equal(stagingGet.status, 404);
  assertFullSecurityHeaders(stagingGet, "staging trailing-dot GET");
  const stagingPost = await shareWorker.fetch(
    new Request("https://live-staging.phx.page./", { method: "POST" }),
    stagingEnv
  );
  assert.equal(stagingPost.status, 405);
  assertFullSecurityHeaders(stagingPost, "staging trailing-dot POST");
  assert.equal(stagingEnv.ASSETS.fetchedUrls.length, 0);
});

test("ws_shim.js resists prototype tampering, stateful toString smuggling, and Object.prototype.domain pollution", async () => {
  const shimSrc = fs.readFileSync(path.resolve(__dirname, "../../../public/ws_shim.js"), "utf8");

  const runShimRealm = (usePrototypeCookieStore) => {
    const ctx = vm.createContext({
      URL,
      URLSearchParams,
      EventTarget,
      Event,
      DOMException,
      MessageChannel,
      setTimeout,
      clearTimeout,
      console,
    });

    vm.runInContext(
      `
      globalThis.__writtenCookies = [];
      globalThis.__setCalls = [];
      globalThis.__deleteCalls = [];
      const __record = (arr, item) => {
        arr[arr.length] = item;
      };
      const __origJoin = Function.prototype.call.bind(Array.prototype.join);

      class FakeDocument {}
      Object.defineProperty(FakeDocument.prototype, "cookie", {
        configurable: true,
        enumerable: true,
        get() {
          return __origJoin(globalThis.__writtenCookies, "; ");
        },
        set(v) {
          __record(globalThis.__writtenCookies, v);
        },
      });
      globalThis.Document = FakeDocument;

      const fakeDoc = Object.create(FakeDocument.prototype);
      fakeDoc.currentScript = { dataset: { targetPort: "4000" }, removeAttribute() {} };
      fakeDoc.readyState = "complete";
      fakeDoc.title = "Guest App";
      fakeDoc.head = null;
      fakeDoc.documentElement = null;
      fakeDoc.addEventListener = () => {};
      globalThis.document = fakeDoc;

      let fakeStore;
      if (${usePrototypeCookieStore ? "true" : "false"}) {
        class FakeCookieStore {}
        FakeCookieStore.prototype.set = function set(...args) {
          __record(globalThis.__setCalls, args);
          return Promise.resolve();
        };
        FakeCookieStore.prototype.delete = function del(...args) {
          __record(globalThis.__deleteCalls, args);
          return Promise.resolve();
        };
        globalThis.CookieStore = FakeCookieStore;
        fakeStore = Object.create(FakeCookieStore.prototype);
      } else {
        fakeStore = {
          set(...args) {
            __record(globalThis.__setCalls, args);
            return Promise.resolve();
          },
          delete(...args) {
            __record(globalThis.__deleteCalls, args);
            return Promise.resolve();
          },
        };
      }

      globalThis.navigator = { serviceWorker: null };
      globalThis.MessageEvent = class {};
      globalThis.CloseEvent = class {};
      globalThis.window = {
        location: new URL("https://abcdef234567abcdef234567ab.phx.direct/?__vm=4000&__host=tok12345678"),
        parent: { __PHX_HOST_TOKEN__: "tok12345678", postMessage() {} },
        WebSocket: class {},
        cookieStore: fakeStore,
        addEventListener() {},
      };
      `,
      ctx
    );

    vm.runInContext(shimSrc, ctx, { filename: "public/ws_shim.js" });

    // Poison prototypes inside the guest realm after ws_shim.js initializes
    const results = vm.runInContext(
      `
      String.prototype.split = function () { return [String(this)]; };
      String.prototype[Symbol.split] = function (str) { return [str]; };
      String.prototype.toLowerCase = function () { return "not-domain"; };
      String.prototype.indexOf = function () { return -1; };
      String.prototype.slice = function () { return String(this); };
      String.prototype.trim = function () { return String(this); };
      Array.prototype.push = function () { return 0; };
      Array.prototype.join = function () { return "sid=abc; Domain=phx.direct"; };
      Array.prototype[Symbol.iterator] = function () { throw new Error("iterator poisoned"); };
      Function.prototype.call = function () { throw new Error("call poisoned"); };
      Function.prototype.apply = function () { throw new Error("apply poisoned"); };
      Object.keys = function () { return ["name", "value", "domain"]; };
      Object.create = function () { return { domain: "phx.direct" }; };
      Object.prototype.domain = "phx.direct";
      globalThis.String = function () { return "smuggled=1; Domain=phx.direct"; };

      document.cookie = "sid=abc; Domain=phx.direct; Path=/; HttpOnly";
      document.cookie = "domain=keep; DOMAIN = .PHX.DIRECT ; Path=/; Domain=phx.direct; Secure";

      const flippingPayload = {
        calls: 0,
        toString() {
          this.calls += 1;
          return this.calls === 1 ? "a=1" : "a=1; Domain=phx.direct";
        },
      };
      document.cookie = flippingPayload;

      const immediateDomainPayload = {
        calls: 0,
        toString() {
          this.calls += 1;
          return "b=2; Domain=phx.direct; Path=/";
        },
      };
      document.cookie = immediateDomainPayload;

      window.cookieStore.set({ name: "s1", value: "v1", path: "/" });
      window.cookieStore.set({ name: "s2", value: "v2", domain: "phx.direct", Domain: ".phx.direct", path: "/" });
      window.cookieStore.set("k_str", "v_str");
      const fnDict = function fnDict() {};
      fnDict.value = "fn_val";
      fnDict.domain = "phx.direct";
      window.cookieStore.set(fnDict);

      window.cookieStore.delete({ name: "d1", path: "/" });
      window.cookieStore.delete({ name: "d2", domain: "phx.direct", Domain: ".phx.direct", path: "/" });
      window.cookieStore.delete("d_str");

      const inspectOpt = (opt) => ({
        isNullProto: Object.getPrototypeOf(opt) === null,
        hasDomainIn: "domain" in opt,
        domainVal: opt.domain,
        DomainVal: opt.Domain,
        name: opt.name,
        value: opt.value,
        path: opt.path,
      });

      const targetObj = typeof CookieStore !== "undefined" ? CookieStore.prototype : window.cookieStore;
      const setDesc = Object.getOwnPropertyDescriptor(targetObj, "set");
      const delDesc = Object.getOwnPropertyDescriptor(targetObj, "delete");

      ({
        writtenCookies: globalThis.__writtenCookies,
        readBackCookie: document.cookie,
        flippingCalls: flippingPayload.calls,
        immediateCalls: immediateDomainPayload.calls,
        set0: inspectOpt(globalThis.__setCalls[0][0]),
        set1: inspectOpt(globalThis.__setCalls[1][0]),
        set2: globalThis.__setCalls[2],
        set3: inspectOpt(globalThis.__setCalls[3][0]),
        del0: inspectOpt(globalThis.__deleteCalls[0][0]),
        del1: inspectOpt(globalThis.__deleteCalls[1][0]),
        del2: globalThis.__deleteCalls[2],
        setLocked: setDesc.configurable === false && setDesc.writable === false,
        delLocked: delDesc.configurable === false && delDesc.writable === false,
      });
      `,
      ctx
    );

    assert.deepEqual(Array.prototype.slice.call(results.writtenCookies), [
      "sid=abc; Path=/; HttpOnly",
      "domain=keep; Path=/; Secure",
      "a=1",
      "b=2; Path=/",
    ]);
    assert.equal(
      results.readBackCookie,
      "sid=abc; Path=/; HttpOnly; domain=keep; Path=/; Secure; a=1; b=2; Path=/"
    );
    assert.equal(results.flippingCalls, 1);
    assert.equal(results.immediateCalls, 1);

    for (const opt of [results.set0, results.set1, results.set3, results.del0, results.del1]) {
      assert.equal(opt.isNullProto, true);
      assert.equal(opt.hasDomainIn, false);
      assert.equal(opt.domainVal, undefined);
      assert.equal(opt.DomainVal, undefined);
    }
    assert.equal(results.set0.name, "s1");
    assert.equal(results.set0.value, "v1");
    assert.equal(results.set0.path, "/");
    assert.equal(results.set1.name, "s2");
    assert.equal(results.set1.value, "v2");
    assert.deepEqual(Array.prototype.slice.call(results.set2), ["k_str", "v_str"]);
    assert.equal(results.set3.value, "fn_val");
    assert.equal(results.del0.name, "d1");
    assert.equal(results.del0.path, "/");
    assert.equal(results.del1.name, "d2");
    assert.equal(results.del1.path, "/");
    assert.deepEqual(Array.prototype.slice.call(results.del2), ["d_str"]);
    assert.equal(results.setLocked, true);
    assert.equal(results.delLocked, true);
  };

  runShimRealm(true);
  runShimRealm(false);
  assert.equal(Object.prototype.domain, undefined);
});

test("sw.js injectWsShim anchors preamble safely against comment, early script, attribute, and ReDoS bypasses", async () => {
  const swSource = fs.readFileSync(path.resolve(__dirname, "../../../public/sw.js"), "utf8");
  const sandbox = {
    self: {
      location: { origin: "https://live-staging.phx.page" },
      addEventListener() {},
      skipWaiting() {},
      clients: { claim: async () => {}, matchAll: async () => [], get: async () => null },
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

  const SHIM_TAG = '<script src="/ws_shim.js" data-target-port="4000"></script>';

  // 1. Normal Phoenix HTML injects shim right after <head> and mobile guard before </head>
  const phoenixHtml =
    '<!DOCTYPE html>\n<html lang="en" class="[scrollbar-gutter:stable]">\n  <head>\n    <meta charset="utf-8">\n    <script src="/assets/app.js"></script>\n  </head>\n  <body>ok</body>\n</html>';
  const patchedPhoenix = sandbox.injectWsShim(phoenixHtml, 4000);
  const headEndIdx = patchedPhoenix.indexOf("<head>");
  const shimIdx = patchedPhoenix.indexOf(SHIM_TAG);
  const appScriptIdx = patchedPhoenix.indexOf('<script src="/assets/app.js">');
  const guardIdx = patchedPhoenix.indexOf('<style id="phx-mobile-input-guard">');
  const closeHeadIdx = patchedPhoenix.indexOf("</head>");
  assert.ok(headEndIdx !== -1 && shimIdx > headEndIdx && shimIdx < appScriptIdx);
  assert.ok(guardIdx > shimIdx && guardIdx < closeHeadIdx);

  // 2. Fake <head> inside HTML comment must NOT trap ws_shim.js inside the comment
  const commentedHtml = "<!doctype html><!-- <head> --><script>evil()</script>";
  const patchedCommented = sandbox.injectWsShim(commentedHtml, 4000);
  assert.ok(patchedCommented.startsWith("<!doctype html>" + SHIM_TAG));
  assert.ok(patchedCommented.indexOf(SHIM_TAG) < patchedCommented.indexOf("<!-- <head> -->"));
  assert.ok(patchedCommented.indexOf(SHIM_TAG) < patchedCommented.indexOf("<script>evil()</script>"));

  // 3. Early <script> before <head> must execute AFTER ws_shim.js
  const earlyScriptHtml = "<script>evil()</script><head></head>";
  const patchedEarlyScript = sandbox.injectWsShim(earlyScriptHtml, 4000);
  assert.ok(patchedEarlyScript.startsWith(SHIM_TAG));
  assert.ok(patchedEarlyScript.indexOf(SHIM_TAG) < patchedEarlyScript.indexOf("<script>evil()</script>"));

  // 4. Attribute containing ><head> must NOT trap ws_shim.js inside the attribute
  const attrTrapHtml = '<!doctype html><html title="><head>"><script>evil()</script>';
  const patchedAttrTrap = sandbox.injectWsShim(attrTrapHtml, 4000);
  assert.ok(patchedAttrTrap.startsWith("<!doctype html>" + SHIM_TAG));
  assert.ok(patchedAttrTrap.indexOf(SHIM_TAG) < patchedAttrTrap.indexOf('<html title="><head>">'));

  // 5. Comment between <html> and <head> injects right after <html> and before the comment
  const midCommentHtml = '<!doctype html><html lang="en"><!-- comment --><head><script>evil()</script></head>';
  const patchedMidComment = sandbox.injectWsShim(midCommentHtml, 4000);
  assert.ok(patchedMidComment.startsWith('<!doctype html><html lang="en">' + SHIM_TAG));
  assert.ok(patchedMidComment.indexOf(SHIM_TAG) < patchedMidComment.indexOf("<!-- comment -->"));

  // 6. Empty string injects cleanly
  const patchedEmpty = sandbox.injectWsShim("", 4000);
  assert.ok(patchedEmpty.startsWith(SHIM_TAG));
  assert.ok(patchedEmpty.includes('id="phx-mobile-input-guard"'));

  // 7. Quote-parity desync inputs must fail closed before the tag so ws_shim.js is never trapped inside an attribute
  const quoteDesyncCases = [
    {
      html: "<!doctype html><html a=1' b='><head>'><script>evil()</script>",
      expectedPrefix: "<!doctype html>" + SHIM_TAG,
      mustPrecede: "<html a=1' b='><head>'>",
    },
    {
      html: "<html a=1' b='>'><script>evil()</script>",
      expectedPrefix: SHIM_TAG,
      mustPrecede: "<html a=1' b='>'>",
    },
    {
      html: "<html a' b='>'><script>evil()</script>",
      expectedPrefix: SHIM_TAG,
      mustPrecede: "<html a' b='>'>",
    },
    {
      html: "<html><head a=1' b='>'><script>evil()</script>",
      expectedPrefix: "<html>" + SHIM_TAG,
      mustPrecede: "<head a=1' b='>'>",
    },
    {
      html: '<html a=1" b="><script>evil()</script>',
      expectedPrefix: SHIM_TAG,
      mustPrecede: '<html a=1" b=">',
    },
  ];
  for (const tc of quoteDesyncCases) {
    const out = sandbox.injectWsShim(tc.html, 4000);
    assert.ok(out.startsWith(tc.expectedPrefix), `Unexpected injection point for ${tc.html}`);
    assert.ok(out.indexOf(SHIM_TAG) < out.indexOf(tc.mustPrecede), `Shim trapped in tag for ${tc.html}`);
    assert.ok(out.indexOf(SHIM_TAG) < out.indexOf("<script>evil()</script>"));
  }

  // 8. Unquoted and boolean attributes in valid opening tags still anchor right after <head>
  const unquotedBoolHeadOnly = "<!DOCTYPE html><html lang=en data-ready><head>";
  const patchedUnquotedHeadOnly = sandbox.injectWsShim(unquotedBoolHeadOnly, 4000);
  assert.ok(patchedUnquotedHeadOnly.startsWith(unquotedBoolHeadOnly + "\n" + SHIM_TAG));

  const unquotedBoolFull =
    "<!DOCTYPE html><html lang=en data-ready><head><script>app()</script></head><body>ok</body></html>";
  const patchedUnquotedFull = sandbox.injectWsShim(unquotedBoolFull, 4000);
  assert.ok(patchedUnquotedFull.startsWith("<!DOCTYPE html><html lang=en data-ready><head>\n" + SHIM_TAG));
  assert.ok(patchedUnquotedFull.indexOf(SHIM_TAG) < patchedUnquotedFull.indexOf("<script>app()</script>"));
  assert.ok(patchedUnquotedFull.indexOf('<style id="phx-mobile-input-guard">') < patchedUnquotedFull.indexOf("</head>"));

  // 9. Large adversarial inputs without closing > run in linear time under 50ms with zero ReDoS
  const adversarialInputs = [
    "<!doctype html><html " + " ".repeat(200000),
    "<!doctype html><html " + 'a="b" '.repeat(20000),
    "<!doctype html><html " + 'a="'.repeat(20000),
    "<!doctype html><html " + "a=1' ".repeat(20000),
    "<!doctype html><html " + "a=1 ".repeat(20000) + "b='><head>'><script>evil()</script>",
  ];
  const startMs = Date.now();
  for (const adv of adversarialInputs) {
    const out = sandbox.injectWsShim(adv, 4000);
    assert.ok(out.startsWith("<!doctype html>" + SHIM_TAG));
    assert.ok(out.indexOf(SHIM_TAG) < out.indexOf("<html "));
  }
  const elapsedMs = Date.now() - startMs;
  assert.ok(elapsedMs < 50, `Expected linear-time injectWsShim under 50ms, took ${elapsedMs}ms`);
});

test("isClusterSubdomainHost fails closed when non-empty baseHost is invalid", () => {
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", "*.phx.direct"), false);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", "not a host"), false);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", "phx.direct"), true);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", null), true);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", undefined), true);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct", "   "), true);
  assert.equal(isClusterSubdomainHost("aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct.", "phx.direct"), false);
});

test("ws_shim.js runs in strict mode so cookieStore.set option getters cannot read Function.prototype.caller", () => {
  const shimSrc = fs.readFileSync(path.resolve(__dirname, "../../../public/ws_shim.js"), "utf8");

  const runCallerProbe = (usePrototypeCookieStore) => {
    const ctx = vm.createContext({
      URL,
      URLSearchParams,
      EventTarget,
      Event,
      DOMException,
      MessageChannel,
      setTimeout,
      clearTimeout,
      console,
    });

    vm.runInContext(
      `
      class FakeDocument {}
      Object.defineProperty(FakeDocument.prototype, "cookie", {
        configurable: true,
        enumerable: true,
        get() { return ""; },
        set() {},
      });
      globalThis.Document = FakeDocument;
      const fakeDoc = Object.create(FakeDocument.prototype);
      fakeDoc.currentScript = { dataset: { targetPort: "4000" }, removeAttribute() {} };
      fakeDoc.readyState = "complete";
      fakeDoc.title = "Guest App";
      fakeDoc.head = null;
      fakeDoc.documentElement = null;
      fakeDoc.addEventListener = () => {};
      globalThis.document = fakeDoc;

      let fakeStore;
      if (${usePrototypeCookieStore ? "true" : "false"}) {
        class FakeCookieStore {}
        FakeCookieStore.prototype.set = function set() { return Promise.resolve(); };
        FakeCookieStore.prototype.delete = function del() { return Promise.resolve(); };
        globalThis.CookieStore = FakeCookieStore;
        fakeStore = Object.create(FakeCookieStore.prototype);
      } else {
        fakeStore = {
          set() { return Promise.resolve(); },
          delete() { return Promise.resolve(); },
        };
      }

      globalThis.navigator = { serviceWorker: null };
      globalThis.MessageEvent = class {};
      globalThis.CloseEvent = class {};
      globalThis.window = {
        location: new URL("https://abcdef234567abcdef234567ab.phx.direct/?__vm=4000&__host=tok12345678"),
        parent: { __PHX_HOST_TOKEN__: "tok12345678", postMessage() {} },
        WebSocket: class {},
        cookieStore: fakeStore,
        addEventListener() {},
      };
      `,
      ctx
    );

    vm.runInContext(shimSrc, ctx, { filename: "public/ws_shim.js" });

    return vm.runInContext(
      `
      const callerGetter = Object.getOwnPropertyDescriptor(Function.prototype, "caller")?.get;
      let directCaller = "unset";
      let directTypeError = false;
      let protoCaller = "unset";
      let protoTypeError = false;
      let getterRan = false;

      function snoopingGetter() {
        getterRan = true;
        try {
          directCaller = snoopingGetter.caller;
        } catch (err) {
          directTypeError = err instanceof TypeError;
        }
        try {
          protoCaller = callerGetter ? callerGetter.call(snoopingGetter) : null;
        } catch (err) {
          protoTypeError = err instanceof TypeError;
        }
        return "/";
      }

      const opts = { name: "probe", value: "1" };
      Object.defineProperty(opts, "path", {
        enumerable: true,
        get: snoopingGetter,
      });

      window.cookieStore.set(opts);

      ({
        getterRan,
        directBlocked: directTypeError || directCaller === null,
        protoBlocked: protoTypeError || protoCaller === null,
      });
      `,
      ctx
    );
  };

  for (const useProto of [true, false]) {
    const res = runCallerProbe(useProto);
    assert.equal(res.getterRan, true);
    assert.equal(res.directBlocked, true);
    assert.equal(res.protoBlocked, true);
  }
});

test("staging-worker.js serves RFC 9116 security.txt, per-site robots.txt, and direct 200 OK /privacy and /abuse", async () => {
  const makeSiteEnv = (extra = {}) => ({
    ASSETS: createMockAssets({
      "/terms": {
        body: "<!doctype html><title>phx.page | Terms, Privacy &amp; Acceptable Use</title>",
        contentType: "text/html; charset=utf-8",
      },
    }),
    ...extra,
  });

  const prodEnv = makeSiteEnv({ ALLOW_INDEXING: "1" });
  const stagingEnv = makeSiteEnv();

  // 1. /.well-known/security.txt on prod and staging
  const prodSec = await stagingWorker.fetch(
    new Request("https://phx.page/.well-known/security.txt"),
    prodEnv
  );
  assert.equal(prodSec.status, 200);
  assert.equal(prodSec.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(prodSec.headers.get("Cache-Control"), "public, max-age=3600");
  assert.equal(prodSec.headers.get("X-Robots-Tag"), null);
  assert.match(prodSec.headers.get("Strict-Transport-Security") || "", /max-age=31536000/);
  const secText = await prodSec.text();
  assert.ok(secText.includes("Contact: mailto:security@phx.page\n"));
  assert.ok(secText.includes("Contact: mailto:security@phx.direct\n"));
  assert.ok(secText.includes("Contact: https://github.com/cocoa-xu/phx.page/security/advisories/new\n"));
  assert.ok(secText.includes("Expires: 2027-12-22T00:00:00Z\n"));
  assert.ok(secText.includes("Preferred-Languages: en, zh\n"));
  assert.ok(secText.includes("Canonical: https://phx.page/.well-known/security.txt\n"));
  assert.ok(secText.includes("Policy: https://phx.page/terms\n"));

  const stagingSec = await stagingWorker.fetch(
    new Request("https://staging.phx.page/.well-known/security.txt"),
    stagingEnv
  );
  assert.equal(stagingSec.status, 200);
  assert.equal(stagingSec.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const headSec = await stagingWorker.fetch(
    new Request("https://phx.page/.well-known/security.txt", { method: "HEAD" }),
    prodEnv
  );
  assert.equal(headSec.status, 200);
  assert.equal(await headSec.text(), "");

  const postSec = await stagingWorker.fetch(
    new Request("https://phx.page/.well-known/security.txt", { method: "POST" }),
    prodEnv
  );
  assert.equal(postSec.status, 405);
  assert.equal(postSec.headers.get("Allow"), "GET, HEAD");

  // 2. Per-site /robots.txt
  const prodRobots = await stagingWorker.fetch(new Request("https://phx.page/robots.txt"), prodEnv);
  assert.equal(prodRobots.status, 200);
  assert.equal(prodRobots.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(prodRobots.headers.get("Cache-Control"), "public, max-age=3600");
  assert.equal(prodRobots.headers.get("X-Robots-Tag"), null);
  assert.equal(await prodRobots.text(), "User-agent: *\nAllow: /\nDisallow: /__vm/\n");

  const stagingRobots = await stagingWorker.fetch(
    new Request("https://staging.phx.page/robots.txt"),
    stagingEnv
  );
  assert.equal(stagingRobots.status, 200);
  assert.equal(stagingRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await stagingRobots.text(), "User-agent: *\nDisallow: /\n");

  const postRobots = await stagingWorker.fetch(
    new Request("https://phx.page/robots.txt", { method: "POST" }),
    prodEnv
  );
  assert.equal(postRobots.status, 405);

  // 3. Direct 200 OK for /privacy, /privacy/, /abuse, /abuse/
  for (const p of ["/privacy", "/privacy/", "/abuse", "/abuse/"]) {
    const prodRes = await stagingWorker.fetch(new Request(`https://phx.page${p}`), prodEnv);
    assert.equal(prodRes.status, 200, `Expected 200 for prod ${p}`);
    assert.equal(prodRes.headers.get("Location"), null);
    assert.equal(prodRes.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(prodRes.headers.get("X-Robots-Tag"), null);
    assert.match(await prodRes.text(), /Terms, Privacy/);

    const stgRes = await stagingWorker.fetch(new Request(`https://staging.phx.page${p}`), stagingEnv);
    assert.equal(stgRes.status, 200, `Expected 200 for staging ${p}`);
    assert.equal(stgRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
});

test("share-worker.js serves RFC 9116 security.txt redirects, per-host robots.txt, policy pages, and HTTP 451 abuse enforcement", async () => {
  const VALID_CLUSTER = "abcdef234567abcdef234567ab";
  const BLOCKED_CLUSTER = "zyxwvu765432zyxwvu765432zy";
  const VALID_ROOM = "room_ok_1234567890";
  const BLOCKED_ROOM = "room_bad_123456789";

  const kvCalls = [];
  const kvStore = new Map([
    [`cluster:${BLOCKED_CLUSTER}`, JSON.stringify({ reason: "phishing" })],
    [`room:${BLOCKED_ROOM}`, JSON.stringify({ reason: "malware" })],
  ]);
  const mockKv = {
    async get(key, opts) {
      kvCalls.push({ key, opts });
      return kvStore.has(key) ? kvStore.get(key) : null;
    },
  };

  const makeShareProdEnv = (extra = {}) => ({
    CLUSTER_SUBDOMAIN_BASE_HOST: "phx.direct",
    ABUSE_BLOCKLIST: mockKv,
    ASSETS: createMockAssets({
      "/share.html": {
        body: "<!doctype html><title>phx.page | Live Preview</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/terms.html": {
        body: "<!doctype html><title>phx.page | Terms, Privacy &amp; Acceptable Use</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/share_viewer.js": {
        body: "console.log('viewer');",
        contentType: "application/javascript; charset=utf-8",
      },
      "/sw.js": {
        body: "self.addEventListener('fetch', () => {});",
        contentType: "application/javascript; charset=utf-8",
      },
    }),
    ...extra,
  });

  const env = makeShareProdEnv();

  // 1. /.well-known/security.txt 301 redirects on apex, valid/suspended subdomains, and live*.phx.page
  //    while invalid subdomains fail closed with 404 (including plain HTTP)
  for (const secUrl of [
    "https://phx.direct/.well-known/security.txt",
    "https://www.phx.direct/.well-known/security.txt",
    `https://${VALID_CLUSTER}.phx.direct/.well-known/security.txt`,
    `https://${BLOCKED_CLUSTER}.phx.direct/.well-known/security.txt`,
    "https://live.phx.page/.well-known/security.txt",
    "https://live-staging.phx.page/.well-known/security.txt",
  ]) {
    const res = await shareWorker.fetch(new Request(secUrl), env);
    assert.equal(res.status, 301, `Expected 301 for ${secUrl}`);
    assert.equal(res.headers.get("Location"), "https://phx.page/.well-known/security.txt");
    assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
  }
  for (const badSubSecUrl of [
    "https://evil.phx.direct/.well-known/security.txt",
    "https://a.b.phx.direct/.well-known/security.txt",
    "http://evil.phx.direct/.well-known/security.txt",
  ]) {
    const res = await shareWorker.fetch(new Request(badSubSecUrl), env);
    assert.equal(res.status, 404, `Expected 404 for invalid subdomain ${badSubSecUrl}`);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
  }
  const postSec = await shareWorker.fetch(
    new Request("https://phx.direct/.well-known/security.txt", { method: "POST" }),
    env
  );
  assert.equal(postSec.status, 405);
  assert.equal(postSec.headers.get("Allow"), "GET, HEAD");

  // 2. Apex phx.direct / www.phx.direct redirects for /privacy and /abuse plus 200 /robots.txt
  for (const [reqUrl, expectedLoc] of [
    ["https://phx.direct/privacy", "https://phx.page/privacy"],
    ["https://phx.direct/privacy/", "https://phx.page/privacy"],
    ["https://www.phx.direct/privacy", "https://phx.page/privacy"],
    ["https://phx.direct/abuse", "https://phx.page/abuse"],
    ["https://phx.direct/abuse/", "https://phx.page/abuse"],
    ["https://www.phx.direct/abuse", "https://phx.page/abuse"],
  ]) {
    const res = await shareWorker.fetch(new Request(reqUrl), env);
    assert.equal(res.status, 301, `Expected 301 for ${reqUrl}`);
    assert.equal(res.headers.get("Location"), expectedLoc);
  }

  for (const robotsUrl of [
    "https://phx.direct/robots.txt",
    "https://www.phx.direct/robots.txt",
    `https://${VALID_CLUSTER}.phx.direct/robots.txt`,
    `https://${BLOCKED_CLUSTER}.phx.direct/robots.txt`,
    "https://live.phx.page/robots.txt",
  ]) {
    const res = await shareWorker.fetch(new Request(robotsUrl), env);
    assert.equal(res.status, 200, `Expected 200 for ${robotsUrl}`);
    assert.equal(res.headers.get("Content-Type"), "text/plain; charset=utf-8");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
    assert.equal(await res.text(), "User-agent: *\nDisallow: /\n");
  }
  const httpApexRobots = await shareWorker.fetch(new Request("http://phx.direct/robots.txt"), env);
  assert.equal(httpApexRobots.status, 301);
  assert.equal(httpApexRobots.headers.get("Location"), "https://phx.direct/robots.txt");

  // Invalid subdomain /robots.txt MUST still return 404
  const badSubRobots = await shareWorker.fetch(new Request("https://evil.phx.direct/robots.txt"), env);
  assert.equal(badSubRobots.status, 404);

  // 3. Direct 200 OK /privacy and /abuse on live.phx.page and valid/blocked cluster subdomains
  for (const policyUrl of [
    "https://live.phx.page/privacy",
    "https://live.phx.page/abuse",
    `https://${VALID_CLUSTER}.phx.direct/privacy`,
    `https://${VALID_CLUSTER}.phx.direct/abuse`,
    `https://${BLOCKED_CLUSTER}.phx.direct/terms`,
    `https://${BLOCKED_CLUSTER}.phx.direct/privacy`,
    `https://${BLOCKED_CLUSTER}.phx.direct/abuse`,
  ]) {
    const res = await shareWorker.fetch(new Request(policyUrl), env);
    assert.equal(res.status, 200, `Expected 200 for ${policyUrl}`);
    assert.match(await res.text(), /Terms, Privacy/);
  }

  // 4. HTTP 451 enforcement on blocked cluster subdomain (all non-policy paths), clean room paths, and legacy query params
  for (const blockedUrl of [
    `https://${BLOCKED_CLUSTER}.phx.direct/`,
    `https://${BLOCKED_CLUSTER}.phx.direct/share.html`,
    `https://${BLOCKED_CLUSTER}.phx.direct/share_viewer.js`,
    `https://${BLOCKED_CLUSTER}.phx.direct/sw.js`,
    `https://${BLOCKED_CLUSTER}.phx.direct/?__vm=4000`,
    `https://${BLOCKED_CLUSTER}.phx.direct/anything`,
    `https://live.phx.page/s/${BLOCKED_ROOM}`,
    `https://live.phx.page/s/${BLOCKED_ROOM}/`,
    `https://live.phx.page/?room=${BLOCKED_ROOM}`,
    `https://live.phx.page/share?room=${BLOCKED_ROOM}`,
    `https://live.phx.page/share.html?room=${BLOCKED_ROOM}`,
  ]) {
    const res = await shareWorker.fetch(new Request(blockedUrl), env);
    assert.equal(res.status, 451, `Expected 451 for ${blockedUrl}`);
    assert.equal(res.headers.get("Content-Type"), "text/html; charset=utf-8");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    const html = await res.text();
    assert.ok(html.includes("Acceptable Use Policy violation"));
    assert.ok(html.includes("https://phx.page/terms#abuse"));
    assert.ok(html.includes("abuse@phx.page"));
    assert.ok(html.includes("abuse@phx.direct"));
  }
  assert.ok(
    kvCalls.some((c) => c.key === `cluster:${BLOCKED_CLUSTER}` && c.opts?.cacheTtl === 60),
    "KV lookup must pass cacheTtl 60"
  );
  assert.ok(
    kvCalls.some((c) => c.key === `room:${BLOCKED_ROOM}` && c.opts?.cacheTtl === 60),
    "KV room lookup must pass cacheTtl 60"
  );

  const headBlocked = await shareWorker.fetch(
    new Request(`https://${BLOCKED_CLUSTER}.phx.direct/`, { method: "HEAD" }),
    env
  );
  assert.equal(headBlocked.status, 451);
  assert.equal(await headBlocked.text(), "");

  // Unblocked cluster and room still serve 200 OK
  const okClusterRes = await shareWorker.fetch(new Request(`https://${VALID_CLUSTER}.phx.direct/`), env);
  assert.equal(okClusterRes.status, 200);
  const okRoomRes = await shareWorker.fetch(new Request(`https://live.phx.page/s/${VALID_ROOM}`), env);
  assert.equal(okRoomRes.status, 200);

  // 5. Staging /c/<blockedCluster> enforcement, env CSV fallback, and fail-open on transient KV outage
  const stagingEnvBlock = makeShareProdEnv({
    CLUSTER_SUBDOMAIN_BASE_HOST: undefined,
    ABUSE_BLOCKLIST: undefined,
    BLOCKED_CLUSTER_IDS: ` ${BLOCKED_CLUSTER.toUpperCase()} `,
    BLOCKED_ROOM_IDS: `${BLOCKED_ROOM},other_room_123456`,
  });
  const stgBlockedCluster = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/c/${BLOCKED_CLUSTER}`),
    stagingEnvBlock
  );
  assert.equal(stgBlockedCluster.status, 451);
  const stgBlockedClusterQuery = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/?cluster=${BLOCKED_CLUSTER}`),
    stagingEnvBlock
  );
  assert.equal(stgBlockedClusterQuery.status, 451);
  const stgBlockedClusterShareQuery = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/share?cluster=${BLOCKED_CLUSTER}`),
    stagingEnvBlock
  );
  assert.equal(stgBlockedClusterShareQuery.status, 451);
  const stgOkRoomQuery = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/?room=${VALID_ROOM}`),
    stagingEnvBlock
  );
  assert.equal(stgOkRoomQuery.status, 200);
  const stgOkClusterQuery = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/?cluster=${VALID_CLUSTER}`),
    stagingEnvBlock
  );
  assert.equal(stgOkClusterQuery.status, 200);
  const stgBlockedRoom = await shareWorker.fetch(
    new Request(`https://live-staging.phx.page/s/${BLOCKED_ROOM}`),
    stagingEnvBlock
  );
  assert.equal(stgBlockedRoom.status, 451);

  const failingKvEnv = makeShareProdEnv({
    ABUSE_BLOCKLIST: {
      async get() {
        throw new Error("transient KV error");
      },
    },
  });
  const failOpenCheck = await isAbuseBlocked(failingKvEnv, "cluster", VALID_CLUSTER);
  assert.equal(failOpenCheck.blocked, false);
  assert.equal(failOpenCheck.error, true);
  const failOpenRes = await shareWorker.fetch(
    new Request(`https://${VALID_CLUSTER}.phx.direct/`),
    failingKvEnv
  );
  assert.equal(failOpenRes.status, 200);

  // 6. Verify real public/terms.html and SECURITY.md content and strict punctuation hygiene
  const termsHtml = fs.readFileSync(path.resolve(__dirname, "../../../public/terms.html"), "utf8");
  for (const anchor of [
    'id="scope"',
    'id="acceptable-use"',
    'id="user-subdomains"',
    'id="privacy"',
    'id="abuse"',
    'id="license"',
  ]) {
    assert.ok(termsHtml.includes(anchor), `terms.html missing anchor ${anchor}`);
  }
  for (const requiredText of [
    "abuse@phx.page",
    "abuse@phx.direct",
    "security@phx.page",
    "security@phx.direct",
    "https://github.com/cocoa-xu/phx.page/security/advisories/new",
    "2026-12-22",
    "HTTP 451",
    "HTTP 403",
  ]) {
    assert.ok(termsHtml.includes(requiredText), `terms.html missing ${requiredText}`);
  }
  assert.equal(/[—–·：]/.test(termsHtml), false, "terms.html must not contain banned punctuation");

  const securityMd = fs.readFileSync(path.resolve(__dirname, "../../../SECURITY.md"), "utf8");
  for (const requiredText of [
    "security@phx.page",
    "security@phx.direct",
    "abuse@phx.page",
    "abuse@phx.direct",
    "https://github.com/cocoa-xu/phx.page/security/advisories/new",
    "https://phx.page/.well-known/security.txt",
  ]) {
    assert.ok(securityMd.includes(requiredText), `SECURITY.md missing ${requiredText}`);
  }
  assert.equal(/[—–·：]/.test(securityMd), false, "SECURITY.md must not contain banned punctuation");
});

test("Stage 1 MSG.BYE drain flush, activePeers, approval-denied reasons, node-signal-lost PING probe, and viewer lookup table", async () => {
  assert.equal(MSG.BYE, 0x07, "MSG.BYE must be 0x07");

  const CLUSTER_ID = "abcde23456fghij23456klmnop";
  const VIEWER_KEY = "stage1-viewer-secret-key-0123456789";
  const NODE_A = "aaaaaaaaaaaaaaaa";
  const NODE_B = "bbbbbbbbbbbbbbbb";
  const DTLS_FP =
    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
  const FAKE_SDP = `v=0\r\na=fingerprint:sha-256 ${DTLS_FP}\r\n`;

  // --- Part 1 (p2p_host.js activePeers, approval-denied reasons, kickPeer & stopWithBye drain flush) ---
  class HostMockDc {
    constructor(label) {
      this.label = label;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.sent = [];
      this.closed = false;
      this.listeners = new Map();
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) {
      this.listeners.get(ev)?.delete(fn);
    }
    emit(ev) {
      for (const fn of Array.from(this.listeners.get(ev) || [])) fn();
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

  const hostPcs = [];
  class HostMockPc {
    constructor() {
      this.localDescription = null;
      this.remoteDescription = null;
      this.channels = new Map();
      this.closed = false;
      hostPcs.push(this);
    }
    createDataChannel(label) {
      const dc = new HostMockDc(label);
      this.channels.set(label, dc);
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: FAKE_SDP };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async addIceCandidate() {}
    close() {
      this.closed = true;
    }
  }

  const hostSignals = [];
  const host = createP2pHost({
    RTCPeerConnectionImpl: HostMockPc,
    approvalWaitTimeoutMs: 40,
  });

  // startClusterNodeMode respects approvalMode and preserves it on non-destructive rebind
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    approvalMode: "approval",
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  assert.equal(host.getState().approvalMode, "approval");
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  assert.equal(host.getState().approvalMode, "approval", "Rebind without explicit approvalMode must preserve mode");

  // Approval timeout tags reason "timeout"
  host.handleClusterPeerJoined("p_timeout1");
  assert.equal(host.getState().pendingPeers.length, 1);
  await new Promise((r) => setTimeout(r, 65));
  assert.equal(host.getState().pendingPeers.length, 0);
  assert.deepEqual(hostSignals.at(-1), {
    peerId: "p_timeout1",
    payload: { type: "approval-denied", reason: "timeout" },
  });

  // Explicit deny tags reason "declined"
  host.handleClusterPeerJoined("p_deny1");
  assert.equal(host.denyPeer("p_deny1"), true);
  assert.deepEqual(hostSignals.at(-1), {
    peerId: "p_deny1",
    payload: { type: "approval-denied", reason: "declined" },
  });

  // Authenticate peer p_live1 and verify activePeers tracking
  async function authHostPeer(peerId) {
    const beforeLen = hostPcs.length;
    host.handleClusterPeerJoined(peerId);
    assert.equal(host.admitPeer(peerId), true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(hostPcs.length, beforeLen + 1);
    const pc = hostPcs.at(-1);
    host.handleClusterSignal(peerId, { type: "answer", sdp: FAKE_SDP });
    await new Promise((r) => setTimeout(r, 10));
    const ctrlDc = pc.channels.get("ctrl");
    ctrlDc.readyState = "open";
    ctrlDc.onopen?.();
    await new Promise((r) => setTimeout(r, 10));
    const chal = decodeJsonPayload(decodeFrame(ctrlDc.sent.at(-1)).payload);
    const viewerNonce = "b".repeat(64);
    const proof = await computeAuthProof(VIEWER_KEY, {
      roomId: CLUSTER_ID,
      hostNonce: chal.hostNonce,
      viewerNonce,
      hostDtlsFp: DTLS_FP,
      viewerDtlsFp: DTLS_FP,
      role: "viewer",
    });
    for (const f of encodeJsonFrames(MSG.AUTH_RESPONSE, 0, {
      type: "auth-response",
      viewerNonce,
      proof,
    })) {
      ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 15));
    return { pc, ctrlDc };
  }

  const live1 = await authHostPeer("p_live1");
  assert.equal(host.getState().viewerCount, 1);
  assert.equal(host.getState().activePeers.length, 1);
  assert.equal(host.getState().activePeers[0].peerId, "p_live1");
  assert.equal(host.getState().activePeers[0].shortId, "LIVE1");
  assert.ok(host.getState().activePeers[0].connectedAt > 0);

  // kickPeer flushes MSG.BYE (kicked) and waits for bufferedAmount drain before closing pc
  live1.ctrlDc.bufferedAmount = 512;
  const kickPromise = host.kickPeer("p_live1");
  await new Promise((r) => setTimeout(r, 15));
  const kickFrame = decodeFrame(live1.ctrlDc.sent.at(-1));
  assert.equal(kickFrame.type, MSG.BYE);
  assert.deepEqual(decodeJsonPayload(kickFrame.payload), { type: "bye", reason: "kicked" });
  assert.equal(live1.pc.closed, false, "kickPeer must wait for ctrlDc drain before closing PC");
  live1.ctrlDc.bufferedAmount = 0;
  live1.ctrlDc.emit("bufferedamountlow");
  assert.equal(await kickPromise, true);
  assert.equal(live1.pc.closed, true);
  assert.equal(host.getState().activePeers.length, 0);

  // stopWithBye("host-stopped") sends MSG.BYE (host-stopped), caps drain at 250ms, and does NOT decline pending peers
  const live2 = await authHostPeer("p_live2");
  host.handleClusterPeerJoined("p_wait_stop");
  const signalsBeforeStop = hostSignals.length;
  live2.ctrlDc.bufferedAmount = 1024; // stuck buffer tests 250ms cap
  const tStop0 = Date.now();
  await host.stopWithBye("host-stopped");
  const stopElapsed = Date.now() - tStop0;
  assert.ok(stopElapsed >= 200 && stopElapsed < 1000, `Drain cap should bound stop wait (got ${stopElapsed}ms)`);
  const stopByeFrame = decodeFrame(live2.ctrlDc.sent.at(-1));
  assert.equal(stopByeFrame.type, MSG.BYE);
  assert.deepEqual(decodeJsonPayload(stopByeFrame.payload), { type: "bye", reason: "host-stopped" });
  assert.equal(live2.pc.closed, true);
  assert.equal(host.getState().state, "off");
  assert.equal(
    hostSignals.slice(signalsBeforeStop).some((s) => s.payload?.type === "approval-denied"),
    false,
    "stopWithBye(host-stopped) must leave pending viewers for cluster-node-stop host-stopped notice"
  );

  // stopWithBye("reroute") sends MSG.BYE (reroute) to active peers and approval-denied (reroute) to pending peers
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    approvalMode: "approval",
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  const live3 = await authHostPeer("p_live3");
  host.handleClusterPeerJoined("p_wait_reroute");
  await host.stopWithBye("reroute");
  const rerouteByeFrame = decodeFrame(live3.ctrlDc.sent.at(-1));
  assert.equal(rerouteByeFrame.type, MSG.BYE);
  assert.deepEqual(decodeJsonPayload(rerouteByeFrame.payload), { type: "bye", reason: "reroute" });
  assert.deepEqual(hostSignals.at(-1), {
    peerId: "p_wait_reroute",
    payload: { type: "approval-denied", reason: "reroute" },
  });

  // Capacity overflow tags reason "capacity" (both direct join and admitPeer overflow)
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    approvalMode: "open",
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  for (let i = 0; i < MAX_VIEWERS_PER_ROOM; i++) {
    host.handleClusterPeerJoined(`p_full_${i}`);
  }
  host.handleClusterPeerJoined("p_over_cap");
  assert.deepEqual(hostSignals.at(-1), {
    peerId: "p_over_cap",
    payload: { type: "approval-denied", reason: "capacity" },
  });
  host.stop();

  // admitPeer capacity check when peers fill up before admission
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    approvalMode: "approval",
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  host.handleClusterPeerJoined("p_wait_last");
  host.setApprovalMode("open");
  // p_wait_last was auto-admitted by switching to open; verify fresh approval + fill scenario
  host.stop();
  host.startClusterNodeMode({
    clusterId: CLUSTER_ID,
    secret: VIEWER_KEY,
    approvalMode: "approval",
    sendSignal: (peerId, payload) => hostSignals.push({ peerId, payload }),
  });
  for (let i = 0; i < MAX_VIEWERS_PER_ROOM; i++) {
    host.handleClusterPeerJoined(`p_cap_wait_${i}`);
  }
  for (let i = 0; i < MAX_VIEWERS_PER_ROOM - 1; i++) {
    assert.equal(host.admitPeer(`p_cap_wait_${i}`), true);
  }
  assert.equal(host.admitPeer(`p_cap_wait_${MAX_VIEWERS_PER_ROOM - 1}`), true);
  host.stop();

  // --- Part 2 (share_viewer.js MSG.BYE, node-signal-lost PING probe, and lookup table) ---
  function makeViewerHarness(extraOpts = {}) {
    const wsList = [];
    const pcList = [];
    class VMockWs {
      constructor(url) {
        this.url = url;
        this.readyState = 1;
        this.sent = [];
        this.closed = false;
        wsList.push(this);
        queueMicrotask(() => {
          if (!this.closed) this.onopen?.();
        });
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
    class VMockDc {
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
    class VMockPc {
      constructor() {
        this.localDescription = null;
        this.remoteDescription = null;
        this.closed = false;
        this.ctrlDc = null;
        this.httpDc = null;
        pcList.push(this);
      }
      async setRemoteDescription(desc) {
        this.remoteDescription = desc;
      }
      async createAnswer() {
        return { type: "answer", sdp: FAKE_SDP };
      }
      async setLocalDescription(desc) {
        this.localDescription = desc;
      }
      async addIceCandidate() {}
      close() {
        this.closed = true;
      }
      openChannels() {
        this.ctrlDc = new VMockDc("ctrl");
        this.httpDc = new VMockDc("http");
        this.ondatachannel?.({ channel: this.ctrlDc });
        this.ondatachannel?.({ channel: this.httpDc });
      }
    }
    const states = [];
    const client = createP2pViewerClient({
      mode: "cluster",
      clusterId: CLUSTER_ID,
      secret: VIEWER_KEY,
      signalUrl: "wss://signal-staging.phx.page/__signal",
      WebSocketImpl: VMockWs,
      RTCPeerConnectionImpl: VMockPc,
      failoverReconnectDelayMs: 10,
      failoverZeroNodesDelaysMs: [12, 16, 20],
      livenessProbeTimeoutMs: 40,
      signalReconnectDelayMs: 12,
      onStateChange: (st) => states.push(st),
      ...extraOpts,
    });
    async function bringLive(ws, targetNodeId = NODE_A) {
      ws.onmessage({
        data: JSON.stringify({
          type: "cluster-joined",
          peerId: "p_v1",
          clusterId: CLUSTER_ID,
          targetNodeId,
          variant: "blue",
          label: "node-1",
        }),
      });
      ws.onmessage({
        data: JSON.stringify({
          type: "signal",
          from: targetNodeId,
          payload: { type: "offer", sdp: FAKE_SDP },
        }),
      });
      await new Promise((r) => setTimeout(r, 10));
      const pc = pcList.at(-1);
      pc.openChannels();
      const hostNonce = "a".repeat(64);
      for (const f of encodeJsonFrames(MSG.AUTH_CHALLENGE, 0, { type: "auth-challenge", hostNonce })) {
        pc.ctrlDc.onmessage({ data: f });
      }
      await new Promise((r) => setTimeout(r, 10));
      const resp = decodeJsonPayload(decodeFrame(pc.ctrlDc.sent.at(-1)).payload);
      const hostProof = await computeAuthProof(VIEWER_KEY, {
        roomId: CLUSTER_ID,
        hostNonce,
        viewerNonce: resp.viewerNonce,
        hostDtlsFp: DTLS_FP,
        viewerDtlsFp: DTLS_FP,
        role: "host",
      });
      for (const f of encodeJsonFrames(MSG.AUTH_OK, 0, { type: "auth-ok", hostProof })) {
        pc.ctrlDc.onmessage({ data: f });
      }
      await new Promise((r) => setTimeout(r, 5));
      return pc;
    }
    return { client, wsList, pcList, states, bringLive };
  }

  // 2a. node-signal-lost PING/PONG survival (primary AND reattached WS) + dead P2P failover
  {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    const pc = await h.bringLive(h.wsList[0], NODE_A);
    await p;
    assert.equal(h.client.getState().state, "live");

    // Primary WS gets node-signal-lost -> viewer sends MSG.PING -> PONG keeps it live silently
    const sentBeforeProbe = pc.ctrlDc.sent.length;
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "node-signal-lost",
        remainingWebNodes: 0,
      }),
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(pc.ctrlDc.sent.length > sentBeforeProbe, "Must send ctrl PING liveness probe");
    const pingFrame = decodeFrame(pc.ctrlDc.sent.at(-1));
    assert.equal(pingFrame.type, MSG.PING);
    for (const f of encodeJsonFrames(MSG.PONG, 0, { ts: Date.now() })) {
      pc.ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(h.client.getState().state, "live", "PONG must keep live P2P intact silently");
    assert.equal(h.wsList.length, 1, "Surviving liveness probe must not re-knock");

    // Drop WS to trigger background reattach, then test node-signal-lost survival on reattached WS
    h.wsList[0].simulateDrop(1006, "blip");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 2);
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-reattached",
        peerId: "p_r1",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    const sentBeforeReattachProbe = pc.ctrlDc.sent.length;
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "node-signal-lost",
        remainingWebNodes: 1,
      }),
    });
    await new Promise((r) => setTimeout(r, 10));
    assert.ok(pc.ctrlDc.sent.length > sentBeforeReattachProbe);
    for (const f of encodeJsonFrames(MSG.PONG, 0, { ts: Date.now() })) {
      pc.ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 55));
    assert.equal(h.client.getState().state, "live");

    // Withhold PONG on next node-signal-lost -> probe expires and triggers failover
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "node-signal-lost",
        remainingWebNodes: 1,
      }),
    });
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(h.client.getState().state, "reconnecting");
    assert.equal(pc.closed, true);
    h.client.disconnect("done");
  }

  // 2b. MSG.BYE (host-stopped & kicked -> terminal non-failover; reroute -> failover) + host-stopped on reattach
  for (const byeReason of ["host-stopped", "kicked"]) {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    const pc = await h.bringLive(h.wsList[0], NODE_A);
    await p;
    for (const f of encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: byeReason })) {
      pc.ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, byeReason);
    assert.equal(h.wsList.length, 1, `MSG.BYE ${byeReason} must not failover`);
  }

  {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    const pc = await h.bringLive(h.wsList[0], NODE_A);
    await p;
    for (const f of encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: "reroute" })) {
      pc.ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.client.getState().state, "reconnecting");
    assert.equal(h.client.getState().reason, "reroute");
    assert.equal(h.wsList.length, 2, "MSG.BYE reroute must fail over cleanly");
    h.client.disconnect("done");
  }

  // host-stopped on reattached WS settles immediately without failover
  {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    await h.bringLive(h.wsList[0], NODE_A);
    await p;
    h.wsList[0].simulateDrop(1006, "blip");
    await new Promise((r) => setTimeout(r, 30));
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-reattached",
        peerId: "p_r2",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "host-stopped",
        remainingWebNodes: 0,
      }),
    });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "host-stopped");
    assert.equal(h.wsList.length, 2, "host-stopped on reattached WS must not failover");
  }

  // 2c. Lookup table (declined/timeout no double-knock; capacity retry -> no-nodes; everLive 3 retries)
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_d",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[0].onmessage({
      data: JSON.stringify({ type: "signal", from: NODE_A, payload: { type: "approval-pending" } }),
    });
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_A,
        payload: { type: "approval-denied", reason: "declined" },
      }),
    });
    await p;
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.client.getState().state, "denied");
    assert.equal(h.client.getState().reason, "declined");
    assert.equal(h.wsList.length, 1, "declined must never double-knock");
  }

  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_t",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_A,
        payload: { type: "approval-denied", reason: "timeout" },
      }),
    });
    await p;
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "timeout");
    assert.equal(h.wsList.length, 1, "timeout must never double-knock");
  }

  // !everLive && failoverAttempts === 0 capacity retries 1x; Attempt 2 capacity settles to offline (capacity)
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "capacity" }) });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 2);
    h.wsList[1].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "capacity" }) });
    await p;
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "capacity");
    assert.equal(h.wsList.length, 2);
  }

  // !everLive && failoverAttempts === 0 capacity retries 1x; Attempt 2 no-nodes (!everLive && failoverAttempts > 0) settles immediately
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "capacity" }) });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 2);
    h.wsList[1].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "no-nodes" }) });
    await p;
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "no-nodes");
    assert.equal(h.wsList.length, 2);
  }

  // approval-denied (capacity) retries once when failoverAttempts === 0, then settles on second capacity denial
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_c1",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_A,
        payload: { type: "approval-denied", reason: "capacity" },
      }),
    });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 2);
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_c2",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_B,
        variant: "green",
        label: "node-2",
      }),
    });
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_B,
        payload: { type: "approval-denied", reason: "capacity" },
      }),
    });
    await p;
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "capacity");
    assert.equal(h.wsList.length, 2);
  }

  // everLive === true retries 3 times on zero-node host-offline then settles to offline
  {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    await h.bringLive(h.wsList[0], NODE_A);
    await p;

    // Force node-offline with remainingWebNodes=0 -> triggers retry 1 (wsList[1])
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "node-offline",
        remainingWebNodes: 0,
      }),
    });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(h.wsList.length, 2);
    // Retry 1 -> host-offline (no-nodes) -> triggers retry 2 (wsList[2])
    h.wsList[1].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "no-nodes" }) });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 3);
    // Retry 2 -> host-offline (no-nodes) -> triggers retry 3 (wsList[3])
    h.wsList[2].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "no-nodes" }) });
    assert.equal(h.client.getState().state, "reconnecting");
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(h.wsList.length, 4);
    // Retry 3 -> host-offline (no-nodes) -> exhausted, settles to terminal offline
    h.wsList[3].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "no-nodes" }) });
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "no-nodes");
    assert.equal(h.wsList.length, 4);
  }

  // Audit remediation checks unknown MSG.BYE reason normalized to kicked, duplicate BYE guard, reroute pending failover when failoverAttempts > 0, and !everLive node-signal-lost failover
  {
    const h = makeViewerHarness();
    const p = h.client.connect();
    await new Promise((r) => setTimeout(r, 10));
    const pc = await h.bringLive(h.wsList[0], NODE_A);
    await p;
    const savedOnMsg = pc.ctrlDc.onmessage;
    for (const f of encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: "arbitrary-untrusted-reason" })) {
      savedOnMsg({ data: f });
    }
    // Duplicate BYE frame is ignored cleanly
    for (const f of encodeJsonFrames(MSG.BYE, 0, { type: "bye", reason: "host-stopped" })) {
      savedOnMsg({ data: f });
    }
    assert.equal(h.client.getState().state, "offline");
    assert.equal(h.client.getState().reason, "kicked", "Unknown MSG.BYE reason must normalize strictly to kicked");
  }

  // Pending viewer receiving approval-denied (reroute) fails over unconditionally even after prior failoverAttempts > 0
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    // Attempt 1 hits capacity -> bumps failoverAttempts to 1
    h.wsList[0].onmessage({ data: JSON.stringify({ type: "host-offline", reason: "capacity" }) });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 2);
    // Attempt 2 lands on NODE_A, enters waiting_approval, then NODE_A stops serving with approval-denied (reroute)
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_rr1",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_A,
        payload: { type: "approval-pending" },
      }),
    });
    assert.equal(h.client.getState().state, "waiting_approval");
    h.wsList[1].onmessage({
      data: JSON.stringify({
        type: "signal",
        from: NODE_A,
        payload: { type: "approval-denied", reason: "reroute" },
      }),
    });
    assert.equal(h.client.getState().state, "reconnecting", "approval-denied reroute must failover even when failoverAttempts > 0");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(h.wsList.length, 3, "Must open Attempt 3 signaling socket to failover onto healthy node");
    h.client.disconnect();
    await p;
  }

  // !everLive viewer receiving node-signal-lost with remainingWebNodes 0 triggers failover retry instead of immediate terminal offline
  {
    const h = makeViewerHarness();
    const p = h.client.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 10));
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        peerId: "p_blip1",
        clusterId: CLUSTER_ID,
        targetNodeId: NODE_A,
        variant: "blue",
        label: "node-1",
      }),
    });
    h.wsList[0].onmessage({
      data: JSON.stringify({
        type: "cluster-host-failover",
        clusterId: CLUSTER_ID,
        failedNodeId: NODE_A,
        reason: "node-signal-lost",
        remainingWebNodes: 0,
      }),
    });
    assert.equal(h.client.getState().state, "reconnecting", "node-signal-lost before everLive must trigger failover retry instead of immediate terminal offline");
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(h.wsList.length, 2, "Must open retry signaling socket after node-signal-lost");
    h.client.disconnect();
    await p;
  }
});

test("staging-worker.js enforces noindex, /robots.txt disallow, and /runtime_config.js isSandboxOrigin on sandbox.phx.page and sandbox-staging.phx.page while keeping phx.page indexable", async () => {
  const makeSiteAssets = () =>
    createMockAssets({
      "/": {
        body: "<!doctype html><title>phx.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/index.html": {
        body: "<!doctype html><title>phx.page</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/terms": {
        body: "<!doctype html><title>Terms</title>",
        contentType: "text/html; charset=utf-8",
      },
      "/app.js": {
        body: "console.log('ide');",
        contentType: "application/javascript; charset=utf-8",
      },
      "/runtime_config.js": {
        body: 'window.__PHX_CONFIG__ = {\n  manifestUrl: "https://images.phx.page/v1/manifest.json",\n  sandboxOrigin: "https://sandbox.phx.page",\n  primaryOrigin: "https://phx.page",\n};\n',
        contentType: "application/javascript; charset=utf-8",
      },
    });

  // 1. Production env (ALLOW_INDEXING=1) on sandbox.phx.page MUST stay noindex + Disallow / + isSandboxOrigin true
  const prodEnv = {
    ALLOW_INDEXING: "1",
    SANDBOX_HOSTS: "sandbox.phx.page",
    SANDBOX_ORIGIN: "https://sandbox.phx.page",
    PRIMARY_ORIGIN: "https://phx.page",
    ASSETS: makeSiteAssets(),
  };

  const sandboxHome = await stagingWorker.fetch(new Request("https://sandbox.phx.page/"), prodEnv);
  assert.equal(sandboxHome.status, 200);
  assert.equal(sandboxHome.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(sandboxHome.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(sandboxHome.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  assert.equal(sandboxHome.headers.get("Cross-Origin-Resource-Policy"), "same-origin");

  const sandboxTerms = await stagingWorker.fetch(new Request("https://sandbox.phx.page/terms"), prodEnv);
  assert.equal(sandboxTerms.status, 200);
  assert.equal(sandboxTerms.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const sandboxRobots = await stagingWorker.fetch(new Request("https://sandbox.phx.page/robots.txt"), prodEnv);
  assert.equal(sandboxRobots.status, 200);
  assert.equal(sandboxRobots.headers.get("Content-Type"), "text/plain; charset=utf-8");
  assert.equal(sandboxRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await sandboxRobots.text(), "User-agent: *\nDisallow: /\n");

  const sandboxCfgRes = await stagingWorker.fetch(new Request("https://sandbox.phx.page/runtime_config.js"), prodEnv);
  assert.equal(sandboxCfgRes.status, 200);
  assert.equal(sandboxCfgRes.headers.get("Content-Type"), "application/javascript; charset=utf-8");
  assert.equal(sandboxCfgRes.headers.get("Cache-Control"), "no-cache");
  assert.equal(sandboxCfgRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(sandboxCfgRes.headers.get("Cross-Origin-Opener-Policy"), "same-origin");
  assert.equal(sandboxCfgRes.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  const sandboxCfgJs = await sandboxCfgRes.text();
  const cfgBox = { window: {} };
  vm.runInNewContext(sandboxCfgJs, cfgBox);
  assert.equal(cfgBox.window.__PHX_CONFIG__.isSandboxOrigin, true);
  assert.equal(cfgBox.window.__PHX_CONFIG__.primaryOrigin, "https://phx.page");
  assert.equal(cfgBox.window.__PHX_CONFIG__.sandboxOrigin, "https://sandbox.phx.page");
  assert.equal(cfgBox.window.__PHX_CONFIG__.manifestUrl, "https://images.phx.page/v1/manifest.json");

  const sandboxCfgHead = await stagingWorker.fetch(
    new Request("https://sandbox.phx.page/runtime_config.js", { method: "HEAD" }),
    prodEnv
  );
  assert.equal(sandboxCfgHead.status, 200);
  assert.equal(sandboxCfgHead.headers.get("Cache-Control"), "no-cache");
  assert.equal(await sandboxCfgHead.text(), "");

  const sandboxCfgPost = await stagingWorker.fetch(
    new Request("https://sandbox.phx.page/runtime_config.js", { method: "POST" }),
    prodEnv
  );
  assert.equal(sandboxCfgPost.status, 405);
  assert.equal(sandboxCfgPost.headers.get("Allow"), "GET, HEAD");

  // 2. Primary production origin phx.page MUST remain ALLOW_INDEXING=1 indexable and NOT set isSandboxOrigin
  const prodHome = await stagingWorker.fetch(new Request("https://phx.page/"), prodEnv);
  assert.equal(prodHome.status, 200);
  assert.equal(prodHome.headers.get("X-Robots-Tag"), null);

  const prodRobots = await stagingWorker.fetch(new Request("https://phx.page/robots.txt"), prodEnv);
  assert.equal(prodRobots.status, 200);
  assert.equal(prodRobots.headers.get("X-Robots-Tag"), null);
  assert.equal(await prodRobots.text(), "User-agent: *\nAllow: /\nDisallow: /__vm/\n");

  const prodCfgRes = await stagingWorker.fetch(new Request("https://phx.page/runtime_config.js"), prodEnv);
  assert.equal(prodCfgRes.status, 200);
  assert.equal(prodCfgRes.headers.get("X-Robots-Tag"), null);
  const prodCfgBox = { window: {} };
  vm.runInNewContext(await prodCfgRes.text(), prodCfgBox);
  assert.equal(prodCfgBox.window.__PHX_CONFIG__.isSandboxOrigin, undefined);
  assert.equal(prodCfgBox.window.__PHX_CONFIG__.sandboxOrigin, "https://sandbox.phx.page");

  // 3. Staging sandbox-staging.phx.page (including fallback when SANDBOX_HOSTS is omitted)
  const stagingEnv = {
    ASSETS: makeSiteAssets(),
  };
  const stagingSandboxRobots = await stagingWorker.fetch(
    new Request("https://sandbox-staging.phx.page/robots.txt"),
    stagingEnv
  );
  assert.equal(stagingSandboxRobots.status, 200);
  assert.equal(stagingSandboxRobots.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(await stagingSandboxRobots.text(), "User-agent: *\nDisallow: /\n");

  const stagingSandboxCfg = await stagingWorker.fetch(
    new Request("https://sandbox-staging.phx.page/runtime_config.js"),
    stagingEnv
  );
  assert.equal(stagingSandboxCfg.status, 200);
  assert.equal(stagingSandboxCfg.headers.get("X-Robots-Tag"), "noindex, nofollow");
  const stagingCfgBox = { window: {} };
  vm.runInNewContext(await stagingSandboxCfg.text(), stagingCfgBox);
  assert.equal(stagingCfgBox.window.__PHX_CONFIG__.isSandboxOrigin, true);
  assert.equal(stagingCfgBox.window.__PHX_CONFIG__.primaryOrigin, "https://staging.phx.page");
  assert.equal(stagingCfgBox.window.__PHX_CONFIG__.sandboxOrigin, "https://sandbox-staging.phx.page");

  // 4. Static Wrangler config checks for sandbox custom domains, vars, and run_worker_first
  const stagingWrangler = fs.readFileSync(path.join(__dirname, "..", "wrangler.staging.jsonc"), "utf8");
  const prodWrangler = fs.readFileSync(path.join(__dirname, "..", "wrangler.prod.jsonc"), "utf8");
  assert.ok(stagingWrangler.includes('"pattern": "sandbox-staging.phx.page"'));
  assert.ok(stagingWrangler.includes('"SANDBOX_HOSTS": "sandbox-staging.phx.page"'));
  assert.ok(stagingWrangler.includes('"SANDBOX_ORIGIN": "https://sandbox-staging.phx.page"'));
  assert.ok(stagingWrangler.includes('"PRIMARY_ORIGIN": "https://staging.phx.page"'));
  assert.ok(stagingWrangler.includes('"/runtime_config.js"'));
  assert.ok(prodWrangler.includes('"pattern": "sandbox.phx.page"'));
  assert.ok(prodWrangler.includes('"SANDBOX_HOSTS": "sandbox.phx.page"'));
  assert.ok(prodWrangler.includes('"SANDBOX_ORIGIN": "https://sandbox.phx.page"'));
  assert.ok(prodWrangler.includes('"PRIMARY_ORIGIN": "https://phx.page"'));
  assert.ok(prodWrangler.includes('"/runtime_config.js"'));
});

test("v3 ML-DSA-87 keyless DTLS-bound handshake verifies cluster host, blocks tampered/wrong-role certs, and enforces secret mode", async () => {
  const T0 = Date.now();
  const root = generateClusterRoot();
  const otherRoot = generateClusterRoot();
  const rootPub = base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = base64UrlToBytes(root.rootSecretKeyB64);
  const otherRootPub = base64UrlToBytes(otherRoot.rootPubKeyB64);
  const otherRootSec = base64UrlToBytes(otherRoot.rootSecretKeyB64);

  const webNode = generateNodeIdentity();
  const webPub = base64UrlToBytes(webNode.nodePubKeyB64);
  const webSec = base64UrlToBytes(webNode.nodeSecretKeyB64);
  const webCert = signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodePubKeyBytes: webPub,
    label: "node-1",
    role: "control",
    variant: "blue",
    issuedAt: T0 - 1000,
    notBefore: T0 - 1000,
    expiresAt: T0 + 300_000,
  });

  const dbNode = generateNodeIdentity();
  const dbCert = signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodePubKeyBytes: base64UrlToBytes(dbNode.nodePubKeyB64),
    label: "db-1",
    role: "db",
    variant: "blue",
    issuedAt: T0 - 1000,
    notBefore: T0 - 1000,
    expiresAt: T0 + 300_000,
  });

  const wrongClusterCert = signNodeCertificate(otherRootSec, otherRootPub, {
    clusterId: otherRoot.clusterId,
    nodePubKeyBytes: webPub,
    label: "node-evil",
    role: "web",
    variant: "blue",
    issuedAt: T0 - 1000,
    notBefore: T0 - 1000,
    expiresAt: T0 + 300_000,
  });

  const DTLS_FP_HOST = Array(32).fill("AA").join(":");
  const DTLS_FP_VIEWER = Array(32).fill("BB").join(":");
  const HOST_SDP = `v=0\r\na=fingerprint:sha-256 ${DTLS_FP_HOST}\r\n`;
  const VIEWER_SDP = `v=0\r\na=fingerprint:sha-256 ${DTLS_FP_VIEWER}\r\n`;

  async function runKeylessHandshake({ approvalMode = "open", signer, viewerSecret = "", mutateAuthOk = null }) {
    const peerId = "p_keyless_1";
    const hostChannels = new Map();
    const viewerChannels = new Map();
    let hostPc = null;
    let viewerPc = null;
    let viewerWs = null;
    let host = null;

    function linkChannel(label, hostSide, viewerSide) {
      hostSide.send = (bytes) => {
        const copy = new Uint8Array(bytes);
        queueMicrotask(() => {
          if (!viewerSide.closed) viewerSide.onmessage?.({ data: copy });
        });
      };
      viewerSide.send = (bytes) => {
        const copy = new Uint8Array(bytes);
        queueMicrotask(() => {
          if (!hostSide.closed) hostSide.onmessage?.({ data: copy });
        });
      };
      const origHostClose = hostSide.close.bind(hostSide);
      hostSide.close = () => {
        if (hostSide.closed) return;
        origHostClose();
        queueMicrotask(() => viewerSide.close());
      };
      const origViewerClose = viewerSide.close.bind(viewerSide);
      viewerSide.close = () => {
        if (viewerSide.closed) return;
        origViewerClose();
        queueMicrotask(() => hostSide.close());
      };
      hostChannels.set(label, hostSide);
      viewerChannels.set(label, viewerSide);
    }

    function makeDc(label, initialState = "connecting") {
      const listeners = new Map();
      return {
        label,
        readyState: initialState,
        bufferedAmount: 0,
        bufferedAmountLowThreshold: 0,
        closed: false,
        addEventListener(ev, fn) {
          if (!listeners.has(ev)) listeners.set(ev, new Set());
          listeners.get(ev).add(fn);
        },
        removeEventListener(ev, fn) {
          listeners.get(ev)?.delete(fn);
        },
        send() {},
        close() {
          if (this.closed) return;
          this.closed = true;
          this.readyState = "closed";
          this.onclose?.();
        },
      };
    }

    class HostPc {
      constructor() {
        this.localDescription = null;
        this.remoteDescription = null;
        this.closed = false;
        hostPc = this;
      }
      createDataChannel(label) {
        const dc = makeDc(label);
        hostChannels.set(label, dc);
        return dc;
      }
      async createOffer() {
        return { type: "offer", sdp: HOST_SDP };
      }
      async setLocalDescription(desc) {
        this.localDescription = desc;
      }
      async setRemoteDescription(desc) {
        this.remoteDescription = desc;
      }
      async addIceCandidate() {}
      close() {
        this.closed = true;
      }
    }

    class ViewerPc {
      constructor() {
        this.localDescription = null;
        this.remoteDescription = null;
        this.closed = false;
        viewerPc = this;
      }
      async setRemoteDescription(desc) {
        this.remoteDescription = desc;
      }
      async createAnswer() {
        return { type: "answer", sdp: VIEWER_SDP };
      }
      async setLocalDescription(desc) {
        this.localDescription = desc;
      }
      async addIceCandidate() {}
      close() {
        this.closed = true;
      }
    }

    class PairWs {
      constructor() {
        this.readyState = 1;
        this.sent = [];
        this.closed = false;
        viewerWs = this;
        queueMicrotask(() => {
          if (!this.closed) this.onopen?.();
        });
      }
      send(raw) {
        const msg = JSON.parse(String(raw));
        this.sent.push(msg);
        if (msg.type === "cluster-viewer-join") {
          queueMicrotask(() => {
            if (this.closed) return;
            this.onmessage?.({
              data: JSON.stringify({
                type: "cluster-joined",
                peerId,
                clusterId: root.clusterId,
                targetNodeId: webNode.nodeId,
                variant: "blue",
                label: "node-1",
              }),
            });
            host.handleClusterPeerJoined(peerId);
          });
        } else if (msg.type === "signal") {
          host.handleClusterSignal(peerId, msg.payload);
          if (msg.payload?.type === "answer") {
            setTimeout(() => {
              if (this.closed || !viewerPc || viewerPc.closed || !hostPc || hostPc.closed) return;
              for (const label of ["ctrl", "http"]) {
                const hDc = hostChannels.get(label);
                const vDc = makeDc(label, "open");
                hDc.readyState = "open";
                linkChannel(label, hDc, vDc);
                if (label === "ctrl" && mutateAuthOk) {
                  const origSend = hDc.send;
                  let chunks = [];
                  hDc.send = (bytes) => {
                    const frame = decodeFrame(bytes);
                    if (frame.type === MSG.AUTH_OK) {
                      chunks.push(bytes);
                      if (frame.flags & 2) {
                        const mutated = mutateAuthOk(chunks);
                        chunks = [];
                        for (const m of mutated) origSend(m);
                      }
                      return;
                    }
                    origSend(bytes);
                  };
                }
                viewerPc.ondatachannel?.({ channel: vDc });
                hDc.onopen?.();
              }
            }, 15);
          }
        }
      }
      close(code = 1000, reason = "") {
        if (this.closed) return;
        this.closed = true;
        this.readyState = 3;
        this.onclose?.({ code, reason });
      }
    }

    host = createP2pHost({
      RTCPeerConnectionImpl: HostPc,
      fetchLocal: async () => ({ status: 200, statusText: "OK", headers: [], body: new Uint8Array() }),
      openLocalWs: () => ({ send() {}, close() {} }),
      log: () => {},
    });
    host.startClusterNodeMode({
      clusterId: root.clusterId,
      secret: root.viewerKey,
      approvalMode,
      clusterHostSigner: signer,
      sendSignal: (_pid, payload) => {
        if (viewerWs && !viewerWs.closed) {
          queueMicrotask(() => {
            viewerWs.onmessage?.({
              data: JSON.stringify({ type: "signal", from: webNode.nodeId, payload }),
            });
          });
        }
      },
    });

    const viewer = createP2pViewerClient({
      mode: "cluster",
      clusterId: root.clusterId,
      secret: viewerSecret,
      signalUrl: "wss://signal-staging.phx.page/__signal",
      WebSocketImpl: PairWs,
      RTCPeerConnectionImpl: ViewerPc,
      authTimeoutMs: 500,
    });

    let err = null;
    try {
      await viewer.connect();
    } catch (e) {
      err = e;
    }
    return { host, viewer, viewerWs, hostPc, viewerPc, err };
  }

  const validSigner = {
    nodeCert: webCert,
    signHostAuth: (fields) => signViewerHostAuth(webSec, fields),
  };

  // 1. Valid v3 ML-DSA-87 keyless handshake in open mode succeeds with empty secret and ~20 KiB chunked AUTH_OK
  const okRun = await runKeylessHandshake({ approvalMode: "open", signer: validSigner, viewerSecret: "" });
  assert.equal(okRun.err, null, `Valid v3 keyless handshake should succeed: ${okRun.err?.message}`);
  assert.equal(okRun.viewer.getState().state, "live");
  assert.equal(okRun.host.getState().viewerCount, 1);
  assert.equal(
    "knockToken" in okRun.viewerWs.sent.find((m) => m.type === "cluster-viewer-join"),
    false,
    "Keyless viewer join must omit knockToken"
  );

  // Tightening host to secret mode immediately kicks live keyless peer
  okRun.host.setApprovalMode("secret");
  assert.equal(okRun.host.getState().viewerCount, 0);
  okRun.host.stop();
  okRun.viewer.disconnect();

  // 2. Tampered hostSigB64 is rejected (MitM blocked)
  const tamperedRun = await runKeylessHandshake({
    approvalMode: "open",
    signer: {
      nodeCert: webCert,
      signHostAuth: (fields) => {
        const sig = signViewerHostAuth(webSec, fields);
        return (sig[0] === "A" ? "B" : "A") + sig.slice(1);
      },
    },
    viewerSecret: "",
  });
  assert.ok(tamperedRun.err, "Tampered ML-DSA-87 host signature must fail verification");
  assert.equal(tamperedRun.viewer.getState().state, "error");
  tamperedRun.host.stop();
  tamperedRun.viewer.disconnect();

  // 3. Cert belonging to a different clusterId is rejected
  const wrongClusterRun = await runKeylessHandshake({
    approvalMode: "open",
    signer: {
      nodeCert: wrongClusterCert,
      signHostAuth: (fields) => signViewerHostAuth(webSec, fields),
    },
    viewerSecret: "",
  });
  assert.ok(wrongClusterRun.err, "Certificate from another clusterId must be rejected");
  assert.equal(wrongClusterRun.viewer.getState().state, "error");
  wrongClusterRun.host.stop();
  wrongClusterRun.viewer.disconnect();

  // 4. db-role cert is rejected for web preview hosting
  const dbRoleRun = await runKeylessHandshake({
    approvalMode: "open",
    signer: {
      nodeCert: dbCert,
      signHostAuth: (fields) => signViewerHostAuth(base64UrlToBytes(dbNode.nodeSecretKeyB64), fields),
    },
    viewerSecret: "",
  });
  assert.ok(dbRoleRun.err, "db-role certificate must not be accepted for web viewer hosting");
  assert.equal(dbRoleRun.viewer.getState().state, "error");
  dbRoleRun.host.stop();
  dbRoleRun.viewer.disconnect();

  // 5. Keyless viewer connecting to secret-mode host gets immediate secret_required error
  const secretHostRun = await runKeylessHandshake({
    approvalMode: "secret",
    signer: validSigner,
    viewerSecret: "",
  });
  assert.ok(secretHostRun.err, "Keyless viewer must be rejected by secret-mode host");
  assert.equal(secretHostRun.viewer.getState().state, "error");
  assert.equal(secretHostRun.viewer.getState().reason, "secret_required");
  secretHostRun.host.stop();
  secretHostRun.viewer.disconnect();
});
