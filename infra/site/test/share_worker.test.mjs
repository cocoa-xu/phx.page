import test from "node:test";
import assert from "node:assert/strict";
import shareWorker from "../share-worker.js";
import stagingWorker from "../staging-worker.js";
import { sanitizeGuestTitle } from "../../../public/share_viewer.js";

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
