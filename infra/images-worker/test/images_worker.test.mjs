import test from "node:test";
import assert from "node:assert/strict";
import worker, { resolvePkgMirrorTarget, resolveGitMirrorTarget } from "../src/index.js";
import { validatePkgPath, attachPkgProxy } from "../../../public/pkg_proxy.js";

function createMockBucket(entries) {
  const map = new Map();
  for (const [key, value] of Object.entries(entries)) {
    const bytes = value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
    const etag = `etag-${key}-${bytes.byteLength}`;
    map.set(key, {
      bytes,
      etag,
      httpEtag: `"${etag}"`,
    });
  }

  const getCalls = [];
  const headCalls = [];

  return {
    map,
    getCalls,
    headCalls,
    setObject(key, value, customEtag = null) {
      const bytes = value instanceof Uint8Array ? value : new TextEncoder().encode(String(value));
      const etag = customEtag || `etag-${key}-${bytes.byteLength}`;
      map.set(key, { bytes, etag, httpEtag: `"${etag}"` });
    },
    async head(key) {
      headCalls.push(key);
      const item = map.get(key);
      if (!item) return null;
      return {
        key,
        size: item.bytes.byteLength,
        etag: item.etag,
        httpEtag: item.httpEtag,
      };
    },
    async get(key, opts = {}) {
      getCalls.push({ key, opts });
      const item = map.get(key);
      if (!item) return null;
      if (opts?.onlyIf?.etagMatches) {
        const expected = String(opts.onlyIf.etagMatches).replace(/^W\//, "").replace(/^"|"$/g, "");
        if (expected !== item.etag) {
          // Real Cloudflare R2 returns R2Object without .body when conditional onlyIf fails.
          return {
            key,
            size: item.bytes.byteLength,
            etag: item.etag,
            httpEtag: item.httpEtag,
          };
        }
      }
      let slice = item.bytes;
      if (opts?.range) {
        const { offset = 0, length = item.bytes.byteLength - offset } = opts.range;
        slice = item.bytes.subarray(offset, offset + length);
      }
      return {
        key,
        size: item.bytes.byteLength,
        etag: item.etag,
        httpEtag: item.httpEtag,
        body: slice,
      };
    },
  };
}

function createEnv() {
  return {
    ALLOWED_ORIGINS: "https://staging.phx.page,https://live-staging.phx.page",
    IMAGES_BUCKET: createMockBucket({
      "staging/manifest.json": JSON.stringify({ version: "poc-0.4.0" }),
      "staging/debian.erofs": new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]),
      "staging/phx-poc-7ea69ee4.erofs": new Uint8Array([10, 20, 30, 40, 50, 60, 70, 80]),
      "staging/unkernel-smp.wasm": new Uint8Array([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
      "staging/unkernel-smp.wasm.br": new Uint8Array([0xbb, 0x72, 0x01]),
      "staging/unkernel-smp.wasm.gz": new Uint8Array([0x1f, 0x8b, 0x08]),
      "staging/phx-preboot-4c-1g.kwsnap.zst": new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 9, 9]),
      "staging/phx-preboot-4c-1g.kwsnap.br": new Uint8Array([0xaa, 0xbb, 0xcc]),
      "v1/debian.erofs": new Uint8Array([99, 99, 99]),
      "manifest.json": JSON.stringify({ prod: true }),
    }),
  };
}

function req(path, { method = "GET", headers = {}, cf = null } = {}) {
  const r = new Request(`https://images-staging.phx.page${path}`, { method, headers });
  if (cf) {
    Object.defineProperty(r, "cf", { value: cf, configurable: true });
  }
  return r;
}

test("CORS, CORP, X-Robots-Tag, OPTIONS, and method allowlist", async () => {
  const env = createEnv();

  const preflight = await worker.fetch(
    req("/staging/debian.erofs", {
      method: "OPTIONS",
      headers: { Origin: "https://staging.phx.page" },
    }),
    env
  );
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get("Access-Control-Allow-Origin"), "https://staging.phx.page");
  assert.equal(preflight.headers.get("Access-Control-Allow-Methods"), "GET, HEAD, OPTIONS");
  assert.equal(
    preflight.headers.get("Access-Control-Allow-Headers"),
    "Range, Cache-Control, Pragma, If-None-Match, If-Modified-Since"
  );
  assert.equal(
    preflight.headers.get("Access-Control-Expose-Headers"),
    "Content-Range, Content-Length, Accept-Ranges, ETag"
  );
  assert.equal(preflight.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
  assert.equal(preflight.headers.get("X-Robots-Tag"), "noindex, nofollow");

  const shareOrigin = await worker.fetch(
    req("/staging/manifest.json", { headers: { Origin: "https://live-staging.phx.page" } }),
    env
  );
  assert.equal(shareOrigin.headers.get("Access-Control-Allow-Origin"), "https://live-staging.phx.page");

  const localOrigin = await worker.fetch(
    req("/staging/manifest.json", { headers: { Origin: "http://127.0.0.1:8080" } }),
    env
  );
  assert.equal(localOrigin.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:8080");

  const disallowed = await worker.fetch(
    req("/staging/manifest.json", { headers: { Origin: "https://evil.example" } }),
    env
  );
  assert.equal(disallowed.headers.get("Access-Control-Allow-Origin"), "https://staging.phx.page");

  const postRes = await worker.fetch(req("/staging/manifest.json", { method: "POST" }), env);
  assert.equal(postRes.status, 405);
  assert.equal(postRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
  assert.equal(postRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
});

test("strict staging/ key allowlist blocks prod v1/, root manifest, traversal, and .wasm.br direct access", async () => {
  const env = createEnv();

  for (const blocked of [
    "/v1/debian.erofs",
    "/manifest.json",
    "/staging/../v1/debian.erofs",
    "/staging/%2e%2e/v1/debian.erofs",
    "/staging/unkernel-smp.wasm.br",
    "/staging/unkernel-smp.wasm.gz",
    "/staging/.hidden.erofs",
    "/staging/nested/debian.erofs",
  ]) {
    const res = await worker.fetch(req(blocked), env);
    assert.equal(res.status, 404, `Expected 404 for ${blocked}`);
    assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
    assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
  }
});

test("staging/manifest.json returns short TTL cache and JSON content type", async () => {
  const env = createEnv();
  const res = await worker.fetch(req("/staging/manifest.json"), env);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Content-Type"), "application/json; charset=utf-8");
  assert.equal(res.headers.get("Cache-Control"), "public, max-age=60, must-revalidate");
  assert.deepEqual(await res.json(), { version: "poc-0.4.0" });
});

test("staging/*.erofs serves raw bytes only with full Range 206/416 and no Content-Encoding", async () => {
  const env = createEnv();

  // Full GET with Accept-Encoding still serves raw (NO Content-Encoding)
  const full = await worker.fetch(
    req("/staging/debian.erofs", { headers: { "Accept-Encoding": "gzip, br, zstd" } }),
    env
  );
  assert.equal(full.status, 200);
  assert.equal(full.headers.get("Content-Encoding"), null);
  assert.equal(full.headers.get("Accept-Ranges"), "bytes");
  assert.equal(full.headers.get("Cache-Control"), "public, max-age=31536000, immutable, no-transform");
  assert.equal((await full.arrayBuffer()).byteLength, 12);

  // Range 206
  const part = await worker.fetch(
    req("/staging/debian.erofs", { headers: { Range: "bytes=2-5" } }),
    env
  );
  assert.equal(part.status, 206);
  assert.equal(part.headers.get("Content-Range"), "bytes 2-5/12");
  assert.equal(part.headers.get("Content-Length"), "4");
  assert.equal(part.headers.get("Content-Encoding"), null);
  assert.deepEqual(new Uint8Array(await part.arrayBuffer()), new Uint8Array([2, 3, 4, 5]));

  // Suffix Range 206
  const suffix = await worker.fetch(
    req("/staging/debian.erofs", { headers: { Range: "bytes=-3" } }),
    env
  );
  assert.equal(suffix.status, 206);
  assert.equal(suffix.headers.get("Content-Range"), "bytes 9-11/12");
  assert.deepEqual(new Uint8Array(await suffix.arrayBuffer()), new Uint8Array([9, 10, 11]));

  // Out-of-bounds Range 416
  const badRange = await worker.fetch(
    req("/staging/debian.erofs", { headers: { Range: "bytes=99-120" } }),
    env
  );
  assert.equal(badRange.status, 416);
  assert.equal(badRange.headers.get("Content-Range"), "bytes */12");
  assert.equal(badRange.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  // ETag 304
  const etag = full.headers.get("ETag");
  const notMod = await worker.fetch(
    req("/staging/debian.erofs", { headers: { "If-None-Match": etag } }),
    env
  );
  assert.equal(notMod.status, 304);
});

test("staging/*.wasm performs virtual content negotiation (br -> gzip -> raw)", async () => {
  const env = createEnv();

  const brRes = await worker.fetch(
    req("/staging/unkernel-smp.wasm", { headers: { "Accept-Encoding": "gzip, deflate, br" } }),
    env
  );
  assert.equal(brRes.status, 200);
  assert.equal(brRes.headers.get("Content-Type"), "application/wasm");
  assert.equal(brRes.headers.get("Content-Encoding"), "br");
  assert.equal(brRes.headers.get("Vary"), "Origin, Accept-Encoding");
  assert.deepEqual(new Uint8Array(await brRes.arrayBuffer()), new Uint8Array([0xbb, 0x72, 0x01]));

  const gzRes = await worker.fetch(
    req("/staging/unkernel-smp.wasm", { headers: { "Accept-Encoding": "gzip, deflate" } }),
    env
  );
  assert.equal(gzRes.status, 200);
  assert.equal(gzRes.headers.get("Content-Type"), "application/wasm");
  assert.equal(gzRes.headers.get("Content-Encoding"), "gzip");
  assert.deepEqual(new Uint8Array(await gzRes.arrayBuffer()), new Uint8Array([0x1f, 0x8b, 0x08]));

  const rawRes = await worker.fetch(req("/staging/unkernel-smp.wasm"), env);
  assert.equal(rawRes.status, 200);
  assert.equal(rawRes.headers.get("Content-Type"), "application/wasm");
  assert.equal(rawRes.headers.get("Content-Encoding"), null);
  assert.equal((await rawRes.arrayBuffer()).byteLength, 8);
});

test("staging/*.kwsnap negotiates zstd -> br -> 404, while .kwsnap.{zst,br} serve raw octet-stream", async () => {
  const env = createEnv();

  const zstNeg = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap", {
      headers: { "Accept-Encoding": "gzip, deflate, br, zstd" },
    }),
    env
  );
  assert.equal(zstNeg.status, 200);
  assert.equal(zstNeg.headers.get("Content-Encoding"), "zstd");
  assert.equal(zstNeg.headers.get("Content-Type"), "application/octet-stream");
  assert.equal(zstNeg.headers.get("Vary"), "Origin, Accept-Encoding");
  assert.deepEqual(new Uint8Array(await zstNeg.arrayBuffer()), new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 9, 9]));

  const brNeg = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap", {
      headers: { "Accept-Encoding": "gzip, deflate, br" },
    }),
    env
  );
  assert.equal(brNeg.status, 200);
  assert.equal(brNeg.headers.get("Content-Encoding"), "br");
  assert.deepEqual(new Uint8Array(await brNeg.arrayBuffer()), new Uint8Array([0xaa, 0xbb, 0xcc]));

  const noSupport = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap", {
      headers: { "Accept-Encoding": "gzip, deflate" },
    }),
    env
  );
  assert.equal(noSupport.status, 404);
  assert.equal(noSupport.headers.get("Vary"), "Origin, Accept-Encoding");
  assert.equal(noSupport.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");

  // Direct Tier 3 raw .kwsnap.zst download: NO Content-Encoding, octet-stream, Range supported
  const rawZst = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap.zst", {
      headers: { "Accept-Encoding": "zstd, br" },
    }),
    env
  );
  assert.equal(rawZst.status, 200);
  assert.equal(rawZst.headers.get("Content-Type"), "application/octet-stream");
  assert.equal(rawZst.headers.get("Content-Encoding"), null);
  assert.equal(rawZst.headers.get("Accept-Ranges"), "bytes");

  const rawBr = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap.br", {
      headers: { "Accept-Encoding": "br", Range: "bytes=0-1" },
    }),
    env
  );
  assert.equal(rawBr.status, 206);
  assert.equal(rawBr.headers.get("Content-Encoding"), null);
  assert.deepEqual(new Uint8Array(await rawBr.arrayBuffer()), new Uint8Array([0xaa, 0xbb]));
});

test("uses request.cf.clientAcceptEncoding over normalized Accept-Encoding and sets no-transform", async () => {
  const env = createEnv();

  // Cloudflare edge normalizes Accept-Encoding to "gzip", hiding zstd/br unless cf.clientAcceptEncoding is read!
  const snapRes = await worker.fetch(
    req("/staging/phx-preboot-4c-1g.kwsnap", {
      headers: { "Accept-Encoding": "gzip" },
      cf: { clientAcceptEncoding: "gzip, deflate, br, zstd" },
    }),
    env
  );
  assert.equal(snapRes.status, 200);
  assert.equal(snapRes.headers.get("Content-Encoding"), "zstd");
  assert.equal(
    snapRes.headers.get("Cache-Control"),
    "public, max-age=31536000, immutable, no-transform"
  );
  assert.deepEqual(
    new Uint8Array(await snapRes.arrayBuffer()),
    new Uint8Array([0x28, 0xb5, 0x2f, 0xfd, 9, 9])
  );

  const wasmRes = await worker.fetch(
    req("/staging/unkernel-smp.wasm", {
      headers: { "Accept-Encoding": "gzip" },
      cf: { clientAcceptEncoding: "gzip, br" },
    }),
    env
  );
  assert.equal(wasmRes.status, 200);
  assert.equal(wasmRes.headers.get("Content-Encoding"), "br");
  assert.equal(
    wasmRes.headers.get("Cache-Control"),
    "public, max-age=31536000, immutable, no-transform"
  );
  assert.deepEqual(new Uint8Array(await wasmRes.arrayBuffer()), new Uint8Array([0xbb, 0x72, 0x01]));
});

test("content-hashed .erofs, If-None-Match before Range (RFC 9110), and atomic onlyIf.etagMatches retry", async () => {
  const env = createEnv();

  // Content-hashed .erofs serves 206 cleanly with onlyIf.etagMatches
  const hashedPart = await worker.fetch(
    req("/staging/phx-poc-7ea69ee4.erofs", {
      headers: { Range: "bytes=1-3" },
    }),
    env
  );
  assert.equal(hashedPart.status, 206);
  assert.equal(hashedPart.headers.get("Content-Range"), "bytes 1-3/8");
  assert.deepEqual(new Uint8Array(await hashedPart.arrayBuffer()), new Uint8Array([20, 30, 40]));
  const lastGet = env.IMAGES_BUCKET.getCalls.at(-1);
  assert.equal(lastGet.opts?.onlyIf?.etagMatches, "etag-staging/phx-poc-7ea69ee4.erofs-8");

  // RFC 9110: If-None-Match takes precedence over Range -> 304 without calling get()
  const etag = hashedPart.headers.get("ETag");
  const getCountBefore = env.IMAGES_BUCKET.getCalls.length;
  const condRange = await worker.fetch(
    req("/staging/phx-poc-7ea69ee4.erofs", {
      headers: { Range: "bytes=0-3", "If-None-Match": etag },
    }),
    env
  );
  assert.equal(condRange.status, 304);
  assert.equal(env.IMAGES_BUCKET.getCalls.length, getCountBefore);

  // TOCTOU overwrite between head() and get(): onlyIf.etagMatches fails once, worker retries with fresh head()
  const origGet = env.IMAGES_BUCKET.get.bind(env.IMAGES_BUCKET);
  let mutatedOnce = false;
  env.IMAGES_BUCKET.get = async (key, opts) => {
    if (!mutatedOnce) {
      mutatedOnce = true;
      env.IMAGES_BUCKET.setObject(key, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]), "etag-v2");
    }
    return origGet(key, opts);
  };
  const atomicRetry = await worker.fetch(
    req("/staging/phx-poc-7ea69ee4.erofs", {
      headers: { Range: "bytes=2-4" },
    }),
    env
  );
  assert.equal(atomicRetry.status, 206);
  assert.equal(atomicRetry.headers.get("Content-Range"), "bytes 2-4/10");
  assert.equal(atomicRetry.headers.get("ETag"), '"etag-v2"');
  assert.deepEqual(new Uint8Array(await atomicRetry.arrayBuffer()), new Uint8Array([3, 4, 5]));

  // Uppercase or overly long .erofs names are rejected
  const badUpper = await worker.fetch(req("/staging/PHX-POC.erofs"), env);
  assert.equal(badUpper.status, 404);
  const tooLong = await worker.fetch(req(`/staging/${"a".repeat(82)}.erofs`), env);
  assert.equal(tooLong.status, 404);
});

// ============================================================================
// /__pkg/ Strictly-Allowlisted Read-Only Package Mirror Tests
// ============================================================================

async function withMockFetch(mockImpl, fn) {
  const origFetch = globalThis.fetch;
  globalThis.fetch = mockImpl;
  try {
    return await fn();
  } finally {
    globalThis.fetch = origFetch;
  }
}

test("/__pkg/{hex,debian,debian-security} proxy valid GET and HEAD requests with sanitized headers & edge caching", async () => {
  const env = createEnv();
  const seen = [];

  await withMockFetch(
    async (url, init) => {
      seen.push({ url: String(url), init });
      const headers = new Headers({
        "Content-Type": "application/octet-stream",
        ETag: '"abc123"',
        "Last-Modified": "Sat, 19 Dec 2026 14:38:05 GMT",
        "Accept-Ranges": "bytes",
        "X-Hex-Freshness": "expires=1797778825; sig=test",
        "Set-Cookie": "session=secret-should-be-stripped; HttpOnly",
        "X-Internal-Secret": "should-not-leak",
      });
      if (init.method === "HEAD") {
        headers.set("Content-Length", "42");
        return new Response(null, { status: 200, headers });
      }
      const payload = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3]);
      headers.set("Content-Length", String(payload.byteLength));
      return new Response(payload, { status: 200, headers });
    },
    async () => {
      // 1. Hex GET (metadata + immutable tarball)
      const hexRes = await worker.fetch(
        req("/__pkg/hex/names", {
          headers: {
            Origin: "https://staging.phx.page",
            Cookie: "secret=1",
            Authorization: "Bearer top-secret",
            Referer: "https://staging.phx.page/private",
            "X-Forwarded-For": "10.0.0.1",
            "If-None-Match": '"old-etag"',
            "If-Modified-Since": "Fri, 18 Dec 2026 00:00:00 GMT",
            Range: "bytes=0-3",
          },
        }),
        env
      );
      assert.equal(hexRes.status, 200);
      assert.equal(hexRes.headers.get("Set-Cookie"), null);
      assert.equal(hexRes.headers.get("X-Internal-Secret"), null);
      assert.equal(hexRes.headers.get("Access-Control-Allow-Origin"), "https://staging.phx.page");
      assert.equal(hexRes.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
      assert.equal(hexRes.headers.get("X-Robots-Tag"), "noindex, nofollow");
      assert.equal(hexRes.headers.get("ETag"), '"abc123"');
      assert.equal(hexRes.headers.get("X-Hex-Freshness"), "expires=1797778825; sig=test");
      assert.match(hexRes.headers.get("Access-Control-Expose-Headers") || "", /X-Hex-Freshness/);
      assert.equal(hexRes.headers.get("Cache-Control"), "public, max-age=3600, no-transform");
      assert.deepEqual(
        new Uint8Array(await hexRes.arrayBuffer()),
        new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3])
      );

      const hexCall = seen.at(-1);
      assert.equal(hexCall.url, "https://repo.hex.pm/names");
      assert.equal(hexCall.init.method, "GET");
      assert.equal(hexCall.init.redirect, "manual");
      assert.equal(hexCall.init.cf?.cacheEverything, true);
      assert.equal(hexCall.init.cf?.cacheTtlByStatus?.["200-299"], 3600);
      assert.equal(hexCall.init.cf?.cacheTtlByStatus?.["404"], 60);
      assert.equal(hexCall.init.headers.get("cookie"), null);
      assert.equal(hexCall.init.headers.get("authorization"), null);
      assert.equal(hexCall.init.headers.get("origin"), null);
      assert.equal(hexCall.init.headers.get("referer"), null);
      assert.equal(hexCall.init.headers.get("x-forwarded-for"), null);
      assert.equal(hexCall.init.headers.get("if-none-match"), '"old-etag"');
      assert.equal(hexCall.init.headers.get("if-modified-since"), "Fri, 18 Dec 2026 00:00:00 GMT");
      assert.equal(hexCall.init.headers.get("range"), "bytes=0-3");

      // Immutable Hex tarball -> 86400s TTL
      const tarballRes = await worker.fetch(req("/__pkg/hex/tarballs/jason-1.4.4.tar"), env);
      assert.equal(tarballRes.status, 200);
      assert.equal(
        tarballRes.headers.get("Cache-Control"),
        "public, max-age=86400, immutable, no-transform"
      );
      assert.equal(seen.at(-1).url, "https://repo.hex.pm/tarballs/jason-1.4.4.tar");
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 86400);

      // 2. Debian GET & HEAD (including + and %2b and ~ and %3a filenames)
      const debHead = await worker.fetch(
        req("/__pkg/debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_riscv64.deb", {
          method: "HEAD",
        }),
        env
      );
      assert.equal(debHead.status, 200);
      assert.equal(debHead.headers.get("Content-Length"), "42");
      assert.equal((await debHead.arrayBuffer()).byteLength, 0);
      assert.equal(
        seen.at(-1).url,
        "https://deb.debian.org/debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_riscv64.deb"
      );
      assert.equal(seen.at(-1).init.method, "HEAD");
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 86400);

      const debEncoded = await worker.fetch(
        req("/__pkg/debian/pool/main/f/foo/foo_1%3a2.3~rc1-1%2bdeb13u1_riscv64.deb"),
        env
      );
      assert.equal(debEncoded.status, 200);
      assert.equal(
        seen.at(-1).url,
        "https://deb.debian.org/debian/pool/main/f/foo/foo_1%3a2.3~rc1-1%2bdeb13u1_riscv64.deb"
      );

      // 3. Debian-security GET & HEAD
      const secRes = await worker.fetch(
        req("/__pkg/debian-security/dists/trixie-security/InRelease"),
        env
      );
      assert.equal(secRes.status, 200);
      assert.equal(
        seen.at(-1).url,
        "https://security.debian.org/debian-security/dists/trixie-security/InRelease"
      );
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 300);

      const secHead = await worker.fetch(
        req("/__pkg/debian-security/dists/trixie-security/InRelease", { method: "HEAD" }),
        env
      );
      assert.equal(secHead.status, 200);
      assert.equal(seen.at(-1).init.method, "HEAD");
    }
  );
});

test("/__pkg/ rejects non-GET/HEAD methods with 405 and zero upstream calls", async () => {
  const env = createEnv();
  let fetchCalls = 0;

  await withMockFetch(
    async () => {
      fetchCalls++;
      return new Response("unexpected", { status: 200 });
    },
    async () => {
      for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        const res = await worker.fetch(req("/__pkg/hex/names", { method }), env);
        assert.equal(res.status, 405, `Expected 405 for ${method}`);
        assert.equal(res.headers.get("Allow"), "GET, HEAD, OPTIONS");
        assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
        assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
      }
    }
  );
  assert.equal(fetchCalls, 0);
});

test("/__pkg/ blocks traversal, encoding tricks, query strings, @ SSRF, and unknown prefixes", async () => {
  const env = createEnv();
  let fetchCalls = 0;

  await withMockFetch(
    async () => {
      fetchCalls++;
      return new Response("unexpected", { status: 200 });
    },
    async () => {
      const blockedRequests = [
        "/__pkg",
        "/__pkg/",
        "/__pkg/hex",
        "/__pkg/hex/",
        "/__pkg/debian/",
        "/__pkg/debian-security/",
        "/__pkg/evil/foo",
        "/__pkg/hex/../secret",
        "/__pkg/hex/%2e%2e/secret",
        "/__pkg/hex/%252e%252e/secret",
        "/__pkg/hex/%25252e%25252e/secret",
        "/__pkg/hex/%252525252e%252525252e/secret",
        "/__pkg/hex/%2525252561",
        "/__pkg/hex/a/%252e/b",
        "/__pkg/hex/foo%5cbar",
        "/__pkg/hex/foo%255cbar",
        "/__pkg/hex/foo//bar",
        "/__pkg/hex/foo%2f%2fbar",
        "/__pkg/hex/@evil.com/pkg",
        "/__pkg/hex/%40evil.com/pkg",
        "/__pkg/hex/names?foo=bar",
        "/__pkg/hex/names?",
        "/__pkg/hex/names%3ffoo=bar",
        "/__pkg/hex/names%23frag",
        "/__pkg/hex/names%00.tar",
        "/__pkg/hex/names%0d%0aX-Test:1",
        "/__pkg/hex/bad%ZZ",
        "/__pkg/hex/http:evil.com",
        `/__pkg/hex/${"a".repeat(512)}`,
      ];

      for (const path of blockedRequests) {
        const res = await worker.fetch(req(path), env);
        assert.ok(
          res.status === 400 || res.status === 403 || res.status === 404,
          `Expected 400/403/404 for ${path}, got ${res.status}`
        );
        assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
        assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
      }
    }
  );
  assert.equal(fetchCalls, 0);

  // Direct raw-target checks (before WHATWG Request URL normalization)
  for (const raw of [
    "/__pkg/hex/a/../names",
    "/__pkg/hex/a/%2e/b",
    "/__pkg/hex/../debian/foo",
    "/__pkg/hex/foo\\bar",
    "/__pkg/hex/names#frag",
    "/__pkg/hex/names?x=1",
    "/__pkg/hex/names\x00",
    "/__pkg/hex/foo/bar/",
    "/__pkg/unknown/foo",
  ]) {
    const out = resolvePkgMirrorTarget(raw);
    assert.equal(out.ok, false, `Expected resolvePkgMirrorTarget to reject ${JSON.stringify(raw)}`);
    const rawReq = {
      method: "GET",
      url: `https://images-staging.phx.page${raw}`,
      headers: new Headers(),
    };
    const res = await worker.fetch(rawReq, env);
    assert.ok(
      res.status === 400 || res.status === 403 || res.status === 404,
      `Expected worker.fetch to reject raw URL ${JSON.stringify(raw)}, got ${res.status}`
    );
  }
});

test("/__pkg/ enforces redirect allowlist and 64 MiB response size cap", async () => {
  const env = createEnv();

  // Disallowed redirect (e.g. downgrade to http://ftp.debian.org or evil host) -> 502
  await withMockFetch(
    async () =>
      new Response(null, {
        status: 301,
        headers: { Location: "http://ftp.debian.org/debian/dists/trixie/InRelease" },
      }),
    async () => {
      const res = await worker.fetch(req("/__pkg/debian/dists/trixie/InRelease"), env);
      assert.equal(res.status, 502);
      assert.equal(res.headers.get("Location"), null);
    }
  );

  // Disallowed encoded redirect traversals & non-converging percent-encoding -> 502
  for (const evilLoc of [
    "https://cdn-fastly.deb.debian.org/debian/%2e%2e/secret",
    "https://cdn-fastly.deb.debian.org/debian/%252e%252e/secret",
    "https://cdn-fastly.deb.debian.org/debian/foo%2f..%2fsecret",
    "https://cdn-fastly.deb.debian.org/debian/%252525252e%252525252e/secret",
    "https://cdn-fastly.deb.debian.org/debian/foo\\bar",
    "https://cdn-fastly.deb.debian.org/debian/dists/trixie/InRelease%00.txt",
  ]) {
    let calls = 0;
    await withMockFetch(
      async () => {
        calls++;
        return new Response(null, {
          status: 302,
          headers: { Location: evilLoc },
        });
      },
      async () => {
        const res = await worker.fetch(req("/__pkg/debian/dists/trixie/InRelease"), env);
        assert.equal(res.status, 502, `Expected 502 for evil redirect ${evilLoc}`);
        assert.equal(calls, 1, `Must NOT follow disallowed redirect ${evilLoc}`);
      }
    );
  }

  // Allowed HTTPS CDN redirect -> followed cleanly
  let hopCount = 0;
  await withMockFetch(
    async (url) => {
      hopCount++;
      if (hopCount === 1) {
        return new Response(null, {
          status: 302,
          headers: {
            Location: "https://cdn-fastly.deb.debian.org/debian/dists/trixie/InRelease",
          },
        });
      }
      assert.equal(
        String(url),
        "https://cdn-fastly.deb.debian.org/debian/dists/trixie/InRelease"
      );
      return new Response("signed-release", {
        status: 200,
        headers: { "Content-Type": "text/plain", "Content-Length": "14" },
      });
    },
    async () => {
      const res = await worker.fetch(req("/__pkg/debian/dists/trixie/InRelease"), env);
      assert.equal(res.status, 200);
      assert.equal(await res.text(), "signed-release");
    }
  );

  // Oversized upstream Content-Length (> 64 MiB) -> 502
  await withMockFetch(
    async () =>
      new Response("x", {
        status: 200,
        headers: { "Content-Length": String(64 * 1024 * 1024 + 1) },
      }),
    async () => {
      const res = await worker.fetch(req("/__pkg/hex/tarballs/huge-1.0.0.tar"), env);
      assert.equal(res.status, 502);
    }
  );
});

// ============================================================================
// public/pkg_proxy.js Unit Tests (validatePkgPath + attachPkgProxy over vsock)
// ============================================================================

test("public/pkg_proxy.js validatePkgPath allows valid mirror paths and rejects all attacks", () => {
  const valid = [
    ["/hex/names", "hex", "names"],
    ["/hex/versions", "hex", "versions"],
    ["/hex/packages/jason", "hex", "packages/jason"],
    ["/hex/tarballs/jason-1.4.4.tar", "hex", "tarballs/jason-1.4.4.tar"],
    ["/debian/dists/trixie/InRelease", "debian", "dists/trixie/InRelease"],
    [
      "/debian/pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_riscv64.deb",
      "debian",
      "pool/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_riscv64.deb",
    ],
    [
      "/debian/pool/main/f/foo/foo_1%3a2.3~rc1-1%2bdeb13u1_arm64.deb",
      "debian",
      "pool/main/f/foo/foo_1%3a2.3~rc1-1%2bdeb13u1_arm64.deb",
    ],
    [
      "/debian-security/dists/trixie-security/main/binary-riscv64/Packages.xz",
      "debian-security",
      "dists/trixie-security/main/binary-riscv64/Packages.xz",
    ],
  ];

  for (const [input, expectedRepo, expectedRel] of valid) {
    const res = validatePkgPath(input);
    assert.equal(res.ok, true, `Expected valid for ${input}: ${res.error || ""}`);
    assert.equal(res.repo, expectedRepo);
    assert.equal(res.relPath, expectedRel);
    assert.equal(res.normalizedPath, input);
  }

  const invalid = [
    "",
    null,
    undefined,
    "/",
    "hex/names",
    "https://evil.com/hex/names",
    "/hex",
    "/hex/",
    "/debian",
    "/debian/",
    "/debian-security",
    "/debian-security/",
    "/evil/foo",
    "/anthropic/v1/messages",
    "/__pkg/hex/names",
    "/hex/../etc/passwd",
    "/hex/a/../b",
    "/hex/%2e%2e/etc/passwd",
    "/hex/%252e%252e/etc/passwd",
    "/hex/%25252e%25252e/etc/passwd",
    "/hex/%252525252e%252525252e/etc/passwd",
    "/hex/%2525252561",
    "/hex/./names",
    "/hex/%2e/names",
    "/hex/foo\\bar",
    "/hex/foo%5cbar",
    "/hex/foo//bar",
    "/hex/foo%2f%2fbar",
    "/hex/names/",
    "/hex/@evil.com/foo",
    "/hex/%40evil.com/foo",
    "/hex/names?foo=bar",
    "/hex/names?",
    "/hex/names%3ffoo=bar",
    "/hex/names#frag",
    "/hex/names%23frag",
    "/hex/names\x00.tar",
    "/hex/names%00.tar",
    "/hex/names%0d%0aX-Injected:1",
    "/hex/names with space",
    "/hex/bad%ZZ",
    "/hex/bad%",
    "/hex/http:evil.com",
    `/hex/${"a".repeat(512)}`,
  ];

  for (const input of invalid) {
    const res = validatePkgPath(input);
    assert.equal(res.ok, false, `Expected invalid for ${JSON.stringify(input)}`);
    assert.ok(res.status === 400 || res.status === 403);
  }
});

function createMockVsockPair(rawRequestStr) {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const writtenChunks = [];
  let resolveClosed;
  const closedPromise = new Promise((r) => {
    resolveClosed = r;
  });
  let wasClosed = false;
  let wasReset = false;

  const readable = new ReadableStream({
    start(controller) {
      if (rawRequestStr.length > 0) {
        controller.enqueue(enc.encode(rawRequestStr));
      }
      controller.close();
    },
  });

  const writable = new WritableStream({
    write(chunk) {
      writtenChunks.push(new Uint8Array(chunk));
    },
  });

  const conn = {
    readable,
    writable,
    closed: closedPromise,
    close() {
      if (!wasClosed) {
        wasClosed = true;
        resolveClosed();
      }
    },
    reset() {
      wasReset = true;
      if (!wasClosed) {
        wasClosed = true;
        resolveClosed();
      }
    },
  };

  return {
    conn,
    async waitDone() {
      await closedPromise;
      let total = 0;
      for (const c of writtenChunks) total += c.byteLength;
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of writtenChunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      return {
        rawBytes: merged,
        text: dec.decode(merged),
        wasClosed,
        wasReset,
      };
    },
  };
}

test("public/pkg_proxy.js attachPkgProxy handles GET, HEAD, pipelined keep-alive, 405, traversal, and detach", async () => {
  let listenPort = null;
  let onConn = null;
  let listenerClosed = false;
  const mockVm = {
    vsock: {
      listen(port, cb) {
        listenPort = port;
        onConn = cb;
        return {
          close() {
            listenerClosed = true;
          },
        };
      },
    },
  };

  const fetched = [];
  const logs = [];
  const detach = attachPkgProxy(mockVm, {
    mirrorBase: "https://images-staging.phx.page/__pkg",
    onLog: (e) => logs.push(e),
    fetchImpl: async (url, init) => {
      fetched.push({ url: String(url), init });
      if (String(url).endsWith("/hex/names")) {
        const body = new TextEncoder().encode("hex-names-payload");
        return new Response(init.method === "HEAD" ? null : body, {
          status: 200,
          headers: {
            "Content-Type": "binary/octet-stream",
            "Content-Length": String(body.byteLength),
            ETag: '"etag-names"',
            "Last-Modified": "Sat, 19 Dec 2026 14:38:05 GMT",
            "X-Hex-Freshness": "expires=123",
            "Set-Cookie": "evil=1",
          },
        });
      }
      if (String(url).endsWith("/debian/dists/trixie/InRelease")) {
        const body = new TextEncoder().encode("inrelease-ok");
        return new Response(body, {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "Content-Length": String(body.byteLength),
            "Accept-Ranges": "bytes",
          },
        });
      }
      return new Response("Not Found", {
        status: 404,
        headers: { "Content-Type": "text/plain", "Content-Length": "9" },
      });
    },
  });

  assert.equal(typeof detach, "function");
  assert.equal(listenPort, 4098);

  // 1. Pipelined keep-alive: HEAD /hex/names + GET /debian/dists/trixie/InRelease (with Connection: close)
  const pipeReq =
    "HEAD /hex/names HTTP/1.1\r\n" +
    "Host: 127.0.0.1:4098\r\n" +
    "If-None-Match: \"old\"\r\n" +
    "Authorization: Bearer leaked-token\r\n" +
    "Cookie: secret=1\r\n" +
    "\r\n" +
    "GET /debian/dists/trixie/InRelease HTTP/1.1\r\n" +
    "Host: 127.0.0.1:4098\r\n" +
    "Connection: close\r\n" +
    "\r\n";

  const p1 = createMockVsockPair(pipeReq);
  onConn(p1.conn);
  const r1 = await p1.waitDone();
  assert.equal(r1.wasReset, false);
  assert.match(r1.text, /^HTTP\/1\.1 200 OK\r\n/);
  assert.match(r1.text, /Content-Length: 17\r\n/);
  assert.match(r1.text, /ETag: "etag-names"\r\n/);
  assert.match(r1.text, /X-Hex-Freshness: expires=123\r\n/);
  assert.match(r1.text, /Connection: keep-alive\r\n/);
  assert.doesNotMatch(r1.text, /Set-Cookie:/i);
  assert.match(r1.text, /HTTP\/1\.1 200 OK\r\nContent-Type: text\/plain\r\nAccept-Ranges: bytes\r\nContent-Length: 12\r\nConnection: close\r\n\r\ninrelease-ok$/);

  assert.equal(fetched.length, 2);
  assert.equal(fetched[0].url, "https://images-staging.phx.page/__pkg/hex/names");
  assert.equal(fetched[0].init.method, "HEAD");
  assert.equal(fetched[0].init.credentials, "omit");
  assert.equal(fetched[0].init.redirect, "error");
  assert.equal(fetched[0].init.headers.get("if-none-match"), '"old"');
  assert.equal(fetched[0].init.headers.get("authorization"), null);
  assert.equal(fetched[0].init.headers.get("cookie"), null);
  assert.equal(fetched[1].url, "https://images-staging.phx.page/__pkg/debian/dists/trixie/InRelease");

  // 2. Method rejection: POST -> 405, zero upstream fetch
  const fetchCountBefore = fetched.length;
  const p2 = createMockVsockPair(
    "POST /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\r\nContent-Length: 4\r\n\r\ntest"
  );
  onConn(p2.conn);
  const r2 = await p2.waitDone();
  assert.match(r2.text, /^HTTP\/1\.1 405 Method Not Allowed\r\n/);
  assert.match(r2.text, /Allow: GET, HEAD\r\n/);
  assert.equal(fetched.length, fetchCountBefore);

  // 3. Traversal rejection: GET /hex/%2e%2e/secret -> 400, zero upstream fetch
  const p3 = createMockVsockPair(
    "GET /hex/%2e%2e/secret HTTP/1.1\r\nHost: 127.0.0.1:4098\r\nConnection: close\r\n\r\n"
  );
  onConn(p3.conn);
  const r3 = await p3.waitDone();
  assert.match(r3.text, /^HTTP\/1\.1 400 Bad Request\r\n/);
  assert.equal(fetched.length, fetchCountBefore);

  // 4. Unknown prefix rejection: GET /anthropic/v1/messages -> 403, zero upstream fetch
  const p4 = createMockVsockPair(
    "GET /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:4098\r\nConnection: close\r\n\r\n"
  );
  onConn(p4.conn);
  const r4 = await p4.waitDone();
  assert.match(r4.text, /^HTTP\/1\.1 403 Forbidden\r\n/);
  assert.equal(fetched.length, fetchCountBefore);

  // 5. Detach cleanly closes listener
  assert.ok(logs.length >= 4);
  detach();
  assert.equal(listenerClosed, true);
});

test("public/pkg_proxy.js enforces strict HTTP/1.1 framing and keep-alive idle timeout", async () => {
  let onConn = null;
  const mockVm = {
    vsock: {
      listen(_port, cb) {
        onConn = cb;
        return { close() {} };
      },
    },
  };

  let fetchCalls = 0;
  const detach = attachPkgProxy(mockVm, {
    mirrorBase: "https://images-staging.phx.page/__pkg",
    idleTimeoutMs: 50,
    fetchImpl: async () => {
      fetchCalls++;
      return new Response("ok", {
        status: 200,
        headers: { "Content-Type": "text/plain", "Content-Length": "2" },
      });
    },
  });

  try {
    // 1. Bare LF inside header line -> 400, zero upstream calls
    const bareLf = createMockVsockPair(
      "GET /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\nX-Smuggled: 1\r\n\r\n"
    );
    onConn(bareLf.conn);
    const rBareLf = await bareLf.waitDone();
    assert.match(rBareLf.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    // 2. Bare CR inside header line -> 400
    const bareCr = createMockVsockPair(
      "GET /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\rX-Smuggled: 1\r\n\r\n"
    );
    onConn(bareCr.conn);
    const rBareCr = await bareCr.waitDone();
    assert.match(rBareCr.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    // 3. Space before colon in header name (RFC 9112 smuggling) -> 400
    const badName = createMockVsockPair(
      "GET /hex/names HTTP/1.1\r\nHost : 127.0.0.1:4098\r\n\r\n"
    );
    onConn(badName.conn);
    const rBadName = await badName.waitDone();
    assert.match(rBadName.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    // 4. Leading whitespace on header line (obs-fold) -> 400
    const obsFold = createMockVsockPair(
      "GET /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\r\n X-Fold: 1\r\n\r\n"
    );
    onConn(obsFold.conn);
    const rObsFold = await obsFold.waitDone();
    assert.match(rObsFold.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    // 5. HTTP/1.1 missing Host header -> 400
    const noHost = createMockVsockPair("GET /hex/names HTTP/1.1\r\n\r\n");
    onConn(noHost.conn);
    const rNoHost = await noHost.waitDone();
    assert.match(rNoHost.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    // 6. HTTP/1.1 duplicate Host header -> 400
    const dupHost = createMockVsockPair(
      "GET /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\r\nHost: evil.com\r\n\r\n"
    );
    onConn(dupHost.conn);
    const rDupHost = await dupHost.waitDone();
    assert.match(rDupHost.text, /^HTTP\/1\.1 400 Bad Request\r\n/);

    assert.equal(fetchCalls, 0);

    // 7. Keep-alive idle timeout closes open socket cleanly after 50ms
    const enc = new TextEncoder();
    const dec = new TextDecoder();
    const written = [];
    let resolveClosed;
    const closedPromise = new Promise((r) => {
      resolveClosed = r;
    });
    let wasClosed = false;
    const readable = new ReadableStream({
      start(controller) {
        // Send one valid HTTP/1.1 keep-alive request, then leave stream open indefinitely
        controller.enqueue(enc.encode("GET /hex/names HTTP/1.1\r\nHost: 127.0.0.1:4098\r\n\r\n"));
      },
    });
    const writable = new WritableStream({
      write(chunk) {
        written.push(new Uint8Array(chunk));
      },
    });
    const idleConn = {
      readable,
      writable,
      closed: closedPromise,
      close() {
        if (!wasClosed) {
          wasClosed = true;
          resolveClosed();
        }
      },
      reset() {
        this.close();
      },
    };
    const t0 = Date.now();
    onConn(idleConn);
    await closedPromise;
    const elapsed = Date.now() - t0;
    assert.equal(wasClosed, true);
    assert.equal(fetchCalls, 1);
    assert.ok(elapsed >= 30 && elapsed < 1000, `Expected idle close ~50ms, got ${elapsed}ms`);
    const respText = written.map((c) => dec.decode(c)).join("");
    assert.match(respText, /^HTTP\/1\.1 200 OK\r\n[\s\S]*\r\n\r\nok$/);
  } finally {
    detach();
  }
});

test("ASSET_PREFIX=v1 strictly serves v1/ objects, blocks staging/, and rejects unknown prefixes", async () => {
  const env = {
    ASSET_PREFIX: "v1",
    ALLOWED_ORIGINS: "https://phx.page,https://live.phx.page",
    IMAGES_BUCKET: createMockBucket({
      "v1/manifest.json": '{"version":"v1"}',
      "staging/manifest.json": '{"version":"staging"}',
    }),
  };

  const okRes = await worker.fetch(
    new Request("https://images.phx.page/v1/manifest.json", {
      headers: { Origin: "https://phx.page" },
    }),
    env
  );
  assert.equal(okRes.status, 200);
  assert.equal(okRes.headers.get("Access-Control-Allow-Origin"), "https://phx.page");
  assert.equal(await okRes.text(), '{"version":"v1"}');

  const blockedStaging = await worker.fetch(
    new Request("https://images.phx.page/staging/manifest.json", {
      headers: { Origin: "https://phx.page" },
    }),
    env
  );
  assert.equal(blockedStaging.status, 404);

  const badPrefixEnv = { ...env, ASSET_PREFIX: "evil" };
  const blockedEvil = await worker.fetch(
    new Request("https://images.phx.page/evil/manifest.json"),
    badPrefixEnv
  );
  assert.equal(blockedEvil.status, 404);
});

// ============================================================================
// /__git/ Strictly-Allowlisted Read-Only Git Archive Proxy Tests
// ============================================================================

test("/__git/ proxies GitHub (default, tag, slash branch, SHA) and GitLab (subgroup, default, sha, path ref) with sanitized headers & edge TTLs", async () => {
  const env = createEnv();
  const seen = [];
  const fakeSha = "b962e71f36a160fc6312781a15db541bbaf43e83";

  await withMockFetch(
    async (url, init) => {
      seen.push({ url: String(url), init });
      if (String(url).includes("missing-ref")) {
        return new Response("Not Found", { status: 404, headers: { "Content-Type": "text/plain" } });
      }
      const headers = new Headers({
        "Content-Type": "application/x-gzip",
        ETag: '"git-etag-1"',
        "Set-Cookie": "gh_sess=secret; HttpOnly",
        "X-Internal-Secret": "do-not-leak",
      });
      const payload = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 1, 2, 3, 4]);
      headers.set("Content-Length", String(payload.byteLength));
      if (init.method === "HEAD") {
        return new Response(null, { status: 200, headers });
      }
      return new Response(payload, { status: 200, headers });
    },
    async () => {
      // 1. GitHub default branch -> HEAD, 120s TTL, stripped cookies/auth
      const ghDefault = await worker.fetch(
        req("/__git/github/phoenixframework/phoenix/tar.gz", {
          headers: {
            Origin: "https://staging.phx.page",
            Cookie: "session=secret",
            Authorization: "Bearer super-secret",
            Referer: "https://staging.phx.page/?repo=phoenixframework/phoenix",
            "X-Forwarded-For": "10.1.2.3",
            "If-None-Match": '"prev"',
          },
        }),
        env
      );
      assert.equal(ghDefault.status, 200);
      assert.equal(ghDefault.headers.get("Set-Cookie"), null);
      assert.equal(ghDefault.headers.get("X-Internal-Secret"), null);
      assert.equal(ghDefault.headers.get("X-Content-Type-Options"), "nosniff");
      assert.equal(ghDefault.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
      assert.equal(ghDefault.headers.get("X-Phx-Git-Host"), "codeload.github.com");
      assert.equal(ghDefault.headers.get("Cache-Control"), "public, max-age=120, no-transform");
      assert.match(ghDefault.headers.get("Access-Control-Expose-Headers") || "", /X-Phx-Git-Host/);
      assert.equal(seen.at(-1).url, "https://codeload.github.com/phoenixframework/phoenix/tar.gz/HEAD");
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 120);
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["404"], 60);
      assert.equal(seen.at(-1).init.headers.get("cookie"), null);
      assert.equal(seen.at(-1).init.headers.get("authorization"), null);
      assert.equal(seen.at(-1).init.headers.get("origin"), null);
      assert.equal(seen.at(-1).init.headers.get("referer"), null);
      assert.equal(seen.at(-1).init.headers.get("x-forwarded-for"), null);
      assert.equal(seen.at(-1).init.headers.get("if-none-match"), '"prev"');
      assert.equal(seen.at(-1).init.headers.get("accept"), "*/*");
      assert.equal(seen.at(-1).init.headers.get("accept-language"), "en");

      // 2. GitHub tag
      const ghTag = await worker.fetch(req("/__git/github/owner/phx.page/tar.gz/v1.0.0"), env);
      assert.equal(ghTag.status, 200);
      assert.equal(seen.at(-1).url, "https://codeload.github.com/owner/phx.page/tar.gz/v1.0.0");
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 120);

      // 3. GitHub slash branch
      const ghSlash = await worker.fetch(req("/__git/github/owner/repo/tar.gz/feat/foo/bar"), env);
      assert.equal(ghSlash.status, 200);
      assert.equal(seen.at(-1).url, "https://codeload.github.com/owner/repo/tar.gz/feat/foo/bar");

      // 4. GitHub 40-char commit SHA -> 86400s immutable TTL
      const ghSha = await worker.fetch(req(`/__git/github/owner/repo/tar.gz/${fakeSha}`), env);
      assert.equal(ghSha.status, 200);
      assert.equal(ghSha.headers.get("Cache-Control"), "public, max-age=86400, immutable, no-transform");
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 86400);

      // 5. GitHub HEAD request returns empty body
      const ghHead = await worker.fetch(req("/__git/github/owner/repo/tar.gz", { method: "HEAD" }), env);
      assert.equal(ghHead.status, 200);
      assert.equal((await ghHead.arrayBuffer()).byteLength, 0);

      // 6. GitLab nested subgroup default branch
      const glDefault = await worker.fetch(req("/__git/gitlab/group/sub/repo/archive.tar.gz"), env);
      assert.equal(glDefault.status, 200);
      assert.equal(glDefault.headers.get("X-Phx-Git-Host"), "gitlab.com");
      assert.equal(
        seen.at(-1).url,
        "https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/repository/archive.tar.gz"
      );
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 120);

      // 7. GitLab query ?sha= with slash branch (percent-encoded %2F)
      const glQuery = await worker.fetch(
        req("/__git/gitlab/group/sub/repo/archive.tar.gz?sha=feat%2Ffoo"),
        env
      );
      assert.equal(glQuery.status, 200);
      assert.equal(
        seen.at(-1).url,
        "https://gitlab.com/api/v4/projects/group%2Fsub%2Frepo/repository/archive.tar.gz?sha=feat%2Ffoo"
      );

      // 8. GitLab path ref with 40-char commit SHA -> 86400s immutable TTL
      const glSha = await worker.fetch(
        req(`/__git/gitlab/group/repo/archive.tar.gz/${fakeSha}`),
        env
      );
      assert.equal(glSha.status, 200);
      assert.equal(glSha.headers.get("Cache-Control"), "public, max-age=86400, immutable, no-transform");
      assert.equal(
        seen.at(-1).url,
        `https://gitlab.com/api/v4/projects/group%2Frepo/repository/archive.tar.gz?sha=${fakeSha}`
      );
      assert.equal(seen.at(-1).init.cf?.cacheTtlByStatus?.["200-299"], 86400);

      // 9. 404 response gets 60s cache TTL
      const notFound = await worker.fetch(req("/__git/github/owner/repo/tar.gz/missing-ref"), env);
      assert.equal(notFound.status, 404);
      assert.equal(notFound.headers.get("Cache-Control"), "public, max-age=60, no-transform");
    }
  );
});

test("/__git/ blocks traversal, double-encoding, @ SSRF, query injection, non-GET/HEAD 405, disallowed redirects, and >32 MiB cap", async () => {
  const env = createEnv();
  let fetchCalls = 0;

  // 1. Non-GET/HEAD -> 405 with zero upstream calls
  await withMockFetch(
    async () => {
      fetchCalls++;
      return new Response("unexpected", { status: 200 });
    },
    async () => {
      for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        const res = await worker.fetch(req("/__git/github/owner/repo/tar.gz", { method }), env);
        assert.equal(res.status, 405, `Expected 405 for ${method}`);
        assert.equal(res.headers.get("Allow"), "GET, HEAD, OPTIONS");
      }

      const blockedPaths = [
        "/__git",
        "/__git/",
        "/__git/bitbucket/owner/repo/tar.gz",
        "/__git/github/owner/repo",
        "/__git/github/owner/repo/zipball",
        "/__git/github/owner/repo/tar.gz/",
        "/__git/github/owner@evil.com/repo/tar.gz",
        "/__git/github/owner/repo/tar.gz?sha=main",
        "/__git/github/owner/repo/tar.gz/%2e%2e/secret",
        "/__git/github/owner/repo/tar.gz/%252e%252e/secret",
        "/__git/github/owner/repo/tar.gz/foo%5cbar",
        "/__git/github/owner/repo/tar.gz/foo%00bar",
        "/__git/github/owner/repo/tar.gz/-evil-flag",
        "/__git/gitlab/onlyone/archive.tar.gz",
        "/__git/gitlab/group/repo/archive.tar.gz?sha=main&private_token=x",
        "/__git/gitlab/group/repo/archive.tar.gz?sha=%2e%2e",
        "/__git/gitlab/group/repo/archive.tar.gz?sha=%252e%252e",
        "/__git/gitlab/group/repo/archive.tar.gz?sha=%252f..%252f",
        "/__git/gitlab/group/repo/archive.tar.gz/main?sha=main",
        "/__git/gitlab/group%2F..%2Fevil/repo/archive.tar.gz",
        "/__git/gitlab/group/@evil/archive.tar.gz",
        `/__git/github/owner/repo/tar.gz/${"a".repeat(512)}`,
      ];

      for (const p of blockedPaths) {
        const res = await worker.fetch(req(p), env);
        assert.ok(
          res.status === 400 || res.status === 403 || res.status === 404,
          `Expected 400/403/404 for ${p}, got ${res.status}`
        );
        assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
        assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
      }
    }
  );
  assert.equal(fetchCalls, 0);

  // Raw unnormalized target checks (before WHATWG Request URL normalization)
  for (const raw of [
    "/__git/github/owner/repo/tar.gz/../../secret",
    "/__git/github/owner/repo/tar.gz/feat/../main",
    "/__git/github/owner/repo/tar.gz/foo\\bar",
    "/__git/github/owner/repo/tar.gz/main#frag",
    "/__git/github/owner/repo/tar.gz/main\x00",
    "/__git/github/owner/repo/tar.gz/main branch",
    "/__git/gitlab/group/../other/archive.tar.gz",
  ]) {
    const out = resolveGitMirrorTarget(raw);
    assert.equal(out.ok, false, `Expected resolveGitMirrorTarget to reject ${JSON.stringify(raw)}`);
    const rawReq = {
      method: "GET",
      url: `https://images-staging.phx.page${raw}`,
      headers: new Headers(),
    };
    const res = await worker.fetch(rawReq, env);
    assert.ok(
      res.status === 400 || res.status === 403 || res.status === 404,
      `Expected worker.fetch to reject raw URL ${JSON.stringify(raw)}, got ${res.status}`
    );
  }

  // 2. Disallowed redirect host & HTTP downgrade -> 502 with 1 fetch only
  for (const evilLoc of [
    "https://evil.example/owner/repo/tar.gz/HEAD",
    "http://codeload.github.com/owner/repo/tar.gz/HEAD",
    "https://api.github.com/repos/owner/repo/tarball/HEAD",
    "https://codeload.github.com/owner/repo/tar.gz/%2e%2e/secret",
    "https://169.254.169.254/latest/meta-data/",
  ]) {
    let calls = 0;
    await withMockFetch(
      async () => {
        calls++;
        return new Response(null, { status: 302, headers: { Location: evilLoc } });
      },
      async () => {
        const res = await worker.fetch(req("/__git/github/owner/repo/tar.gz"), env);
        assert.equal(res.status, 502, `Expected 502 for disallowed redirect ${evilLoc}`);
        assert.equal(calls, 1, `Must not follow disallowed redirect ${evilLoc}`);
      }
    );
  }

  // 3. Max 2 redirects enforced (3rd redirect -> 502)
  let hopCalls = 0;
  await withMockFetch(
    async () => {
      hopCalls++;
      return new Response(null, {
        status: 302,
        headers: { Location: `https://codeload.github.com/owner/repo/tar.gz/hop${hopCalls}` },
      });
    },
    async () => {
      const res = await worker.fetch(req("/__git/github/owner/repo/tar.gz"), env);
      assert.equal(res.status, 502);
      assert.equal(hopCalls, 3); // initial + 2 redirects -> 3rd redirect rejected
    }
  );

  // 4. Oversized archive via Content-Length (>32 MiB) -> 502
  await withMockFetch(
    async () =>
      new Response("x", {
        status: 200,
        headers: { "Content-Length": String(32 * 1024 * 1024 + 1) },
      }),
    async () => {
      const res = await worker.fetch(req("/__git/github/owner/repo/tar.gz"), env);
      assert.equal(res.status, 502);
    }
  );

  // 5. Oversized archive via chunked stream without Content-Length (>32 MiB) -> stream errors!
  await withMockFetch(
    async () => {
      let sent = 0;
      const chunk = new Uint8Array(4 * 1024 * 1024);
      const stream = new ReadableStream({
        pull(controller) {
          if (sent >= 36 * 1024 * 1024) {
            controller.close();
            return;
          }
          sent += chunk.byteLength;
          controller.enqueue(chunk);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "Content-Type": "application/x-gzip" },
      });
    },
    async () => {
      const res = await worker.fetch(req("/__git/github/owner/repo/tar.gz"), env);
      assert.equal(res.status, 200);
      await assert.rejects(() => res.arrayBuffer(), /exceeds maximum size limit/i);
    }
  );
});

test("dedicated sandbox origins are allowlisted in images-worker CORS configs", async () => {
  const env = createEnv();
  env.ALLOWED_ORIGINS = "https://staging.phx.page,https://sandbox-staging.phx.page,https://live-staging.phx.page";
  const res = await worker.fetch(
    req("/staging/manifest.json", { headers: { Origin: "https://sandbox-staging.phx.page" } }),
    env
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://sandbox-staging.phx.page");
  assert.equal(res.headers.get("Cross-Origin-Resource-Policy"), "cross-origin");
});
