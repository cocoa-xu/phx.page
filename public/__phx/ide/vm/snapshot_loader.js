// Pre-patched Wasm streaming compiler, snapshot acquisition, manifest SHA
// collection, browser CSPRNG entropy generation, and post-paint OPFS warming.

import { assetFetchInit } from "../core/runtime_env.js";
import {
  writeCachedSnapStream,
  isOpfsSnapCacheSupported,
  hasKwsnMagic,
} from "./snap_cache_io.js";
import {
  createSnapshotAbortError,
  hasZstdMagic,
  verifySnapshotSha256,
  decompressZstdOffMainThread,
} from "./zstd_decompress.js";

export { hasZstdMagic, verifySnapshotSha256, decompressZstdOffMainThread };

export function withVersionQuery(url, ver) {
  if (!url || !ver) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}v=${encodeURIComponent(ver)}`;
}

export function deriveNativeSnapUrl(urlStr, { manifestBaseUrl, currentOrigin } = {}) {
  if (!urlStr || typeof urlStr !== "string") return null;
  try {
    const base =
      manifestBaseUrl || new URL("/dist/manifest.json", currentOrigin || "https://phx.page/");
    const resolved = new URL(urlStr, base);
    if (
      !resolved.pathname.endsWith(".kwsnap.zst") &&
      !resolved.pathname.endsWith(".kwsnap3.zst")
    ) {
      return null;
    }
    resolved.pathname = resolved.pathname.slice(0, -".zst".length);
    if (currentOrigin && resolved.origin === currentOrigin) {
      return resolved.pathname + resolved.search;
    }
    if (resolved.origin === base.origin) return resolved.href;
    return null;
  } catch {
    return null;
  }
}

export function resolveNativeSnapUrl(preset, { manifestBaseUrl, currentOrigin } = {}) {
  const candidate =
    preset?.rawUrl || deriveNativeSnapUrl(preset?.url, { manifestBaseUrl, currentOrigin });
  if (!candidate) return null;
  try {
    const base =
      manifestBaseUrl || new URL("/dist/manifest.json", currentOrigin || "https://phx.page/");
    const resolved = new URL(candidate, base);
    if (currentOrigin && resolved.origin === currentOrigin) {
      return resolved.pathname + resolved.search;
    }
    if (resolved.origin === base.origin) return resolved.href;
    return null;
  } catch {
    return null;
  }
}

export function collectActiveManifestSnapShas(manifestObj) {
  const activeShas = new Set();
  for (const p of Object.values(manifestObj?.presets || {})) {
    const baseSha = p?.rawSha256 || p?.sha256;
    if (baseSha) activeShas.add(baseSha);
    const pgSha = p?.postgres?.rawSha256 || p?.postgres?.sha256;
    if (pgSha) activeShas.add(pgSha);
  }
  return activeShas;
}

export function generateBrowserEntropyPayload() {
  if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
    return { entropyB64: "", secretKeyBase: "", seedWords: null };
  }
  const entropy = new Uint8Array(64);
  const secretBytes = new Uint8Array(64);
  const seedU32 = new Uint32Array(3);
  crypto.getRandomValues(entropy);
  crypto.getRandomValues(secretBytes);
  crypto.getRandomValues(seedU32);
  let bin = "";
  for (let i = 0; i < entropy.length; i++) bin += String.fromCharCode(entropy[i]);
  let secretHex = "";
  for (let i = 0; i < secretBytes.length; i++) {
    secretHex += secretBytes[i].toString(16).padStart(2, "0");
  }
  return {
    entropyB64: btoa(bin),
    secretKeyBase: secretHex,
    seedWords: [
      Math.max(1, seedU32[0] & 0x7fffffff),
      Math.max(1, seedU32[1] & 0x7fffffff),
      Math.max(1, seedU32[2] & 0x7fffffff),
    ],
  };
}

export function createSnapshotLoader(ctx) {
  const { runtimeEnv } = ctx.stores;
  const compiledWasmCache = new Map();

  function fetchWithEnv(url, init) {
    return ctx.win && typeof ctx.win.fetch === "function" ? ctx.win.fetch(url, init) : fetch(url, init);
  }

  function getUrlContext() {
    return {
      manifestBaseUrl: runtimeEnv.MANIFEST_BASE_URL,
      currentOrigin: ctx.win?.location?.origin || runtimeEnv.MANIFEST_BASE_URL?.origin,
    };
  }

  function deriveNativeUrl(urlStr) {
    return deriveNativeSnapUrl(urlStr, getUrlContext());
  }

  function resolveNativeUrl(preset) {
    return resolveNativeSnapUrl(preset, getUrlContext());
  }

  function getKernelVersionToken(useSmp) {
    const k = useSmp ? "smp" : "up";
    const manifest = ctx.state.manifest;
    return manifest?.kernels?.[k]?.sha256 || manifest?.version || "";
  }

  function getCompiledKernelModule(useSmp) {
    const key = useSmp ? "smp" : "up";
    const ver = getKernelVersionToken(useSmp);
    const cacheKey = `${key}:${ver}`;
    if (compiledWasmCache.has(cacheKey)) return compiledWasmCache.get(cacheKey);

    const manifest = ctx.state.manifest;
    const expectedBytes =
      typeof manifest?.kernels?.[key]?.bytes === "number" && manifest.kernels[key].bytes > 0
        ? manifest.kernels[key].bytes
        : 0;
    const baseUrl = runtimeEnv.resolveManifestAssetUrl(
      manifest?.kernels?.[key]?.url || (useSmp ? "unkernel-smp.wasm" : "unkernel-up.wasm")
    );
    const url = withVersionQuery(baseUrl, ver);
    const p = (async () => {
      try {
        const resp = await fetchWithEnv(url, assetFetchInit(url));
        if (!resp.ok) {
          if (resp.status === 404) {
            compiledWasmCache.delete(cacheKey);
            return null;
          }
          throw new Error(`HTTP ${resp.status} fetching ${url}`);
        }
        const ct = (resp.headers.get("content-type") || "").toLowerCase();
        let sourceResp = resp;
        if (resp.body && typeof resp.body.getReader === "function") {
          const hasEncoding = Boolean(resp.headers.get("content-encoding"));
          const headerLen = Number(resp.headers.get("content-length")) || 0;
          const totalBytes = hasEncoding ? expectedBytes : headerLen || expectedBytes;
          const reader = resp.body.getReader();
          let loaded = 0;
          let lastReportAt = 0;
          ctx.actions.reportKernelWasmBootProgress?.(0, totalBytes, false);
          const trackedStream = new ReadableStream({
            async pull(controller) {
              const { value, done } = await reader.read();
              if (done) {
                ctx.actions.reportKernelWasmBootProgress?.(loaded, totalBytes, true);
                controller.close();
                return;
              }
              if (value && value.byteLength > 0) {
                loaded += value.byteLength;
                const now = performance.now();
                if (now - lastReportAt >= 60) {
                  lastReportAt = now;
                  ctx.actions.reportKernelWasmBootProgress?.(loaded, totalBytes, false);
                }
                controller.enqueue(value);
              }
            },
            cancel(reason) {
              return reader.cancel(reason);
            },
          });
          sourceResp = new Response(trackedStream, {
            status: resp.status,
            headers: new Headers({
              "content-type": resp.headers.get("content-type") || "application/wasm",
            }),
          });
        }
        if (typeof WebAssembly.compileStreaming === "function" && ct.includes("application/wasm")) {
          return await WebAssembly.compileStreaming(sourceResp);
        }
        const buf = await sourceResp.arrayBuffer();
        return await WebAssembly.compile(buf);
      } catch {
        compiledWasmCache.delete(cacheKey);
        return null;
      }
    })();
    compiledWasmCache.set(cacheKey, p);
    return p;
  }

  function decompressZstd(zstBytes, { signal = null } = {}) {
    return decompressZstdOffMainThread(zstBytes, {
      signal,
      onLog: (line) => ctx.actions.logVm?.(line),
    });
  }

  async function acquireSnapshot(
    presetKey,
    preset,
    { skipNative = false, signal = null, onProgress = null } = {}
  ) {
    void presetKey;
    const snapCacheKey = preset.rawSha256 || preset.sha256 || "";
    const expectedRawBytes =
      typeof preset.rawBytes === "number" && preset.rawBytes > 0 ? preset.rawBytes : null;

    const tFetch = performance.now();
    const baseNativeUrl = resolveNativeUrl(preset);
    const nativeUrl =
      !skipNative && baseNativeUrl ? withVersionQuery(baseNativeUrl, snapCacheKey) : null;
    const fallbackUrl = withVersionQuery(preset.url, snapCacheKey);
    const extraOpts = signal ? { signal } : {};

    let snapResp = null;
    if (nativeUrl) {
      try {
        const r = await fetchWithEnv(nativeUrl, assetFetchInit(nativeUrl, extraOpts));
        if (r.ok) snapResp = r;
        else r.body?.cancel?.().catch(() => {});
      } catch (err) {
        if (signal?.aborted) throw err;
      }
    }
    if (!snapResp) {
      snapResp = await fetchWithEnv(fallbackUrl, assetFetchInit(fallbackUrl, extraOpts));
    }
    if (!snapResp.ok) {
      snapResp.body?.cancel?.().catch(() => {});
      throw new Error(`HTTP ${snapResp.status} fetching ${snapResp.url || fallbackUrl}`);
    }

    let bytes;
    if (snapResp.body && typeof snapResp.body.getReader === "function") {
      const hasEncoding = Boolean(snapResp.headers.get("content-encoding"));
      const headerLen = Number(snapResp.headers.get("content-length")) || 0;
      const decodedHint =
        Number(snapResp.headers.get("x-decoded-length")) ||
        (hasEncoding && expectedRawBytes ? expectedRawBytes : 0);
      const totalBytes = hasEncoding ? decodedHint : headerLen;
      const reader = snapResp.body.getReader();
      const chunks = [];
      let loaded = 0;
      let lastReportAt = 0;
      onProgress?.({ stage: "download", loaded: 0, total: totalBytes, done: false });
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (signal?.aborted) {
            try { await reader.cancel(); } catch {}
            throw createSnapshotAbortError("Snapshot fetch aborted");
          }
          if (done) break;
          if (value && value.byteLength > 0) {
            chunks.push(value);
            loaded += value.byteLength;
            const now = performance.now();
            if (now - lastReportAt >= 60) {
              lastReportAt = now;
              onProgress?.({ stage: "download", loaded, total: totalBytes, done: false });
            }
          }
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      onProgress?.({ stage: "download", loaded, total: totalBytes || loaded, done: true });
      bytes = new Uint8Array(loaded);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
    } else {
      bytes = new Uint8Array(await snapResp.arrayBuffer());
    }
    if (signal?.aborted) {
      bytes = null;
      throw createSnapshotAbortError("Snapshot fetch aborted");
    }
    const fetchMs = Math.round(performance.now() - tFetch);

    if (hasKwsnMagic(bytes)) {
      if (expectedRawBytes != null && bytes.byteLength !== expectedRawBytes) {
        throw new Error(
          `Snapshot byte length mismatch (got ${bytes.byteLength}, expected ${expectedRawBytes})`
        );
      }
      onProgress?.({ stage: "verify" });
      await verifySnapshotSha256(bytes, preset.rawSha256, null, signal);
      return { rawSnap: bytes, source: "http-native", fetchMs, decMs: 0, shouldCacheOpfs: true };
    }

    if (hasZstdMagic(bytes)) {
      ctx.actions.setStatus?.(
        `Decompressing ${(bytes.byteLength / 1048576).toFixed(1)} MB...`,
        "neutral",
        "Decompressing..."
      );
      onProgress?.({ stage: "decompress", bytes: bytes.byteLength });
      const tDec = performance.now();
      const { bytes: rawSnap, sha256: workerSha256 } = await decompressZstd(bytes, { signal });
      bytes = null;
      if (signal?.aborted) throw createSnapshotAbortError("Snapshot decompression aborted");
      const decMs = Math.round(performance.now() - tDec);
      if (!hasKwsnMagic(rawSnap)) {
        throw new Error("Decompressed snapshot failed KWSN magic check");
      }
      if (expectedRawBytes != null && rawSnap.byteLength !== expectedRawBytes) {
        throw new Error(
          `Decompressed snapshot byte length mismatch (got ${rawSnap.byteLength}, expected ${expectedRawBytes})`
        );
      }
      onProgress?.({ stage: "verify" });
      await verifySnapshotSha256(rawSnap, preset.rawSha256, workerSha256, signal);
      return {
        rawSnap,
        source: "http-worker-zstd",
        fetchMs,
        decMs,
        shouldCacheOpfs: true,
      };
    }

    throw new Error(`Unexpected snapshot magic bytes from ${snapResp.url || fallbackUrl}`);
  }

  function scheduleBackgroundOpfsCacheFromUrl(
    presetKey,
    sha256,
    versionedUrl,
    expectedBytes,
    paintPromise,
    myGen,
    signal = null
  ) {
    if (!versionedUrl || !sha256 || !isOpfsSnapCacheSupported() || signal?.aborted) return;

    const activeShas = collectActiveManifestSnapShas(ctx.state.manifest);
    let scheduledHandle = null;
    let scheduledIsIdle = false;
    const onAbort = () => {
      if (scheduledHandle !== null) {
        if (scheduledIsIdle && typeof cancelIdleCallback === "function") {
          cancelIdleCallback(scheduledHandle);
        } else {
          clearTimeout(scheduledHandle);
        }
        scheduledHandle = null;
      }
    };
    signal?.addEventListener("abort", onAbort, { once: true });

    const runWarmCache = async () => {
      scheduledHandle = null;
      signal?.removeEventListener("abort", onAbort);
      if (myGen !== ctx.state.bootGen || signal?.aborted) return;
      let res = null;
      try {
        const pageHref = ctx.win?.location?.href || "https://phx.page/";
        const pageOrigin = ctx.win?.location?.origin || new URL(pageHref).origin;
        const resolvedUrl = new URL(versionedUrl, pageHref);
        const isSameOrigin = resolvedUrl.origin === pageOrigin;
        if (!isSameOrigin && resolvedUrl.origin !== runtimeEnv.MANIFEST_BASE_URL.origin) return;
        // Same-origin uses only-if-cached to guarantee zero duplicate download;
        // cross-origin manifest assets use force-cache with cors and same-origin credentials.
        res = await fetchWithEnv(
          versionedUrl,
          isSameOrigin
            ? { cache: "only-if-cached", mode: "same-origin", ...(signal ? { signal } : {}) }
            : {
                cache: "force-cache",
                mode: "cors",
                credentials: "same-origin",
                ...(signal ? { signal } : {}),
              }
        );
        if (myGen !== ctx.state.bootGen || signal?.aborted || !res.ok || !res.body) {
          res?.body?.cancel?.().catch(() => {});
          return;
        }
        const tW = performance.now();
        const ok = await writeCachedSnapStream(presetKey, sha256, res.body, {
          expectedBytes,
          activeShas,
          onLog: (line) => ctx.actions.logVm?.(line),
          signal,
        });
        if (ok && myGen === ctx.state.bootGen) {
          const sizeLabel =
            typeof expectedBytes === "number" && expectedBytes > 0
              ? ` (${(expectedBytes / 1048576).toFixed(1)} MiB)`
              : "";
          ctx.actions.logVm?.(
            `[opfs-cache] Cached ${presetKey}${sizeLabel} (SHA-256 verified) in ${Math.round(performance.now() - tW)} ms`
          );
        }
      } catch {
        if (res?.body && !res.body.locked) res.body.cancel().catch(() => {});
      }
    };

    paintPromise
      .then(() => {
        if (myGen !== ctx.state.bootGen || signal?.aborted) {
          onAbort();
          return;
        }
        if (typeof requestIdleCallback === "function") {
          scheduledIsIdle = true;
          scheduledHandle = requestIdleCallback(() => { void runWarmCache(); }, { timeout: 3000 });
        } else {
          scheduledIsIdle = false;
          scheduledHandle = setTimeout(() => { void runWarmCache(); }, 250);
        }
      })
      .catch(() => { onAbort(); });
  }

  const api = {
    withVersionQuery,
    getCompiledKernelModule,
    hasZstdMagic,
    deriveNativeSnapUrl: deriveNativeUrl,
    resolveNativeSnapUrl: resolveNativeUrl,
    verifySnapshotSha256,
    decompressZstdOffMainThread: decompressZstd,
    acquireSnapshot,
    collectActiveManifestSnapShas,
    generateBrowserEntropyPayload,
    scheduleBackgroundOpfsCacheFromUrl,
  };

  ctx.register(api);
  return api;
}
