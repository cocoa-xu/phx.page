// 3-tier snapshot restore and kernel creation pipeline
// (OPFS SyncAccessHandle, worker HTTP stream, and off-main-thread Zstd fallback),
// data-disk persistence reconciliation, and host-side vsock proxy attachment.

import { attachPkgProxy } from "../../../pkg_proxy.js";
import { attachLlmProxy } from "./llm_vsock_proxy.js";
import {
  getCachedSnapPath,
  writeCachedSnap,
  removeCachedSnap,
  isOpfsSnapCacheSupported,
} from "./snap_cache_io.js";
import { collectActiveManifestSnapShas } from "./snapshot_loader.js";
import { isCorruptSnapshotRestoreError, isUrlStreamFallbackError } from "./disk_specs.js";

function reconcileDataDiskPersistence(ctx, nextVm, { usePersistentOpfsDisk, shouldBootTemporary }) {
  const { storageStore, trustStore, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN } = runtimeEnv;
  const dataDiskState = Array.isArray(nextVm.disks)
    ? nextVm.disks.find((d) => d && d.index === 2) || null
    : null;
  const isSandboxed = trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN;
  const diskPersistent = Boolean(
    usePersistentOpfsDisk &&
      !isSandboxed &&
      (dataDiskState
        ? Boolean(dataDiskState.persistent)
        : !(Array.isArray(nextVm.disks) && nextVm.disks.length > 0))
  );
  storageStore.patch({ vmDataDiskPersistent: diskPersistent });

  if (!diskPersistent) {
    storageStore.patch({ opfsMountedInVm: false });
    if (isSandboxed) {
      storageStore.patch({ opfsHeldByOtherTab: false, opfsUnavailableInSession: false });
      ctx.actions.syncStorageBadge?.();
      ctx.actions.showTempStorageBanner?.("sandbox");
      ctx.actions.logVm?.(
        IS_DEDICATED_SANDBOX_ORIGIN
          ? "[storage] Running on isolated sandbox origin, persistent OPFS disk is detached"
          : "[storage] Running in isolated sandbox mode, persistent OPFS disk is detached"
      );
    } else if (trustStore.getState().pendingColdExternalUrlBoot && shouldBootTemporary) {
      storageStore.patch({ opfsHeldByOtherTab: false, opfsUnavailableInSession: false });
      ctx.actions.syncStorageBadge?.();
      ctx.actions.hideTempStorageBanner?.();
      ctx.actions.logVm?.(
        "[storage] Staging external URL import in sterile temporary VM pending trust decision"
      );
    } else {
      const noticeStr = String(dataDiskState?.notice || "");
      const stBefore = storageStore.getState();
      const looksLikeOtherTab =
        stBefore.opfsHeldByOtherTab || /in use|another tab|DiskInUse/i.test(noticeStr);
      storageStore.markOpfsUnavailable(!looksLikeOtherTab);
      ctx.actions.syncStorageBadge?.();
      if (!storageStore.getState().tempBannerDismissed) {
        ctx.actions.showTempStorageBanner?.(looksLikeOtherTab ? "other-tab" : "unavailable");
      }
      ctx.actions.logVm?.(
        storageStore.getState().opfsHeldByOtherTab
          ? "[storage] Another tab owns persistent storage, running in temporary memory"
          : "[storage] Persistent browser storage unavailable, running in temporary memory"
      );
    }
  } else {
    ctx.actions.hideTempStorageBanner?.();
    ctx.actions.syncStorageBadge?.();
  }
}

function attachVmProxies(ctx, nextVm) {
  const { runtimeEnv } = ctx.stores;
  if (ctx.isLlmProxyDisabled()) {
    ctx.actions.detachLlmProxy?.();
  } else {
    ctx.state.llmProxy = attachLlmProxy(
      nextVm,
      (provider) => ctx.actions.getProviderConfig?.(provider),
      4099
    );
  }
  ctx.state.pkgProxy = attachPkgProxy(nextVm, {
    mirrorBase: runtimeEnv.PKG_MIRROR_BASE,
    port: 4098,
    onLog: (evt) => {
      if (!evt || typeof evt !== "object") return;
      const formatBytes = ctx.actions.formatByteSize || ((b) => `${b} B`);
      const suffix = evt.error
        ? ` (${evt.error})`
        : evt.bytes != null
          ? ` (${formatBytes(evt.bytes)}, ${evt.durationMs ?? 0} ms)`
          : "";
      ctx.actions.logVm?.(
        `[pkg] ${evt.method || "GET"} ${evt.path || ""} -> ${evt.status ?? ""}${suffix}`
      );
    },
  });
}

async function waitForPriorVmStopBeforeKernel(ctx, myGen, bootSignal) {
  if (!ctx.state.vmStopPromise) return false;
  const waitDeadline = Date.now() + 8000;
  let stopTimedOut = false;
  while (ctx.state.vmStopPromise && !stopTimedOut) {
    const remaining = waitDeadline - Date.now();
    if (remaining <= 0) {
      stopTimedOut = true;
      break;
    }
    const pendingStop = ctx.state.vmStopPromise;
    let waitStopTimer = null;
    try {
      await Promise.race([
        pendingStop,
        new Promise((r) => {
          waitStopTimer = setTimeout(() => { stopTimedOut = true; r(); }, remaining);
        }),
      ]);
    } finally {
      if (waitStopTimer) clearTimeout(waitStopTimer);
    }
    if (!stopTimedOut && ctx.state.vmStopPromise === pendingStop) ctx.state.vmStopPromise = null;
    if (myGen !== ctx.state.bootGen || bootSignal.aborted) return true;
  }
  if (stopTimedOut) {
    ctx.actions.logVm?.(
      "Previous VM shutdown timed out after 8000 ms before acquiring OPFS data disk"
    );
  }
  return myGen !== ctx.state.bootGen || bootSignal.aborted;
}

export async function restoreOrColdBootKernel(ctx, opts) {
  const {
    myGen,
    bootSignal,
    presetKey,
    preset,
    bootCpus,
    bootShm,
    wantSmp,
    usePersistentOpfsDisk,
    shouldBootTemporary,
    activeSnapCfg,
    snapPresetCacheId,
    expectedRawSha256,
    snapCacheKey,
    expectedRawBytes,
    versionedNativeUrl,
    distroSpec,
    diskSpecs,
    manifestHasNet = false,
    onVmCommitted = null,
  } = opts;

  let rawSnap = null;
  try {
    if (myGen !== ctx.state.bootGen || bootSignal.aborted) return { aborted: true };
    if (!expectedRawSha256) {
      throw new Error(`Preset ${presetKey} is missing a valid 64-hex rawSha256 integrity digest`);
    }

    const tWasm0 = performance.now();
    const kernelModPromise = ctx.actions.getCompiledKernelModule(wantSmp).then((mod) => ({
      mod,
      ms: Math.round(performance.now() - tWasm0),
    }));
    const tOpfsProbe0 = performance.now();
    const opfsProbePromise = snapCacheKey
      ? getCachedSnapPath(snapPresetCacheId, snapCacheKey, expectedRawBytes).then((hit) => ({
          hit,
          ms: Math.round(performance.now() - tOpfsProbe0),
        }))
      : Promise.resolve({ hit: null, ms: 0 });

    ctx.modules.preloadUiModulesInBackground();

    const [opfsRes, wasmRes] = await Promise.all([opfsProbePromise, kernelModPromise]);
    if (myGen !== ctx.state.bootGen || bootSignal.aborted) return { aborted: true };
    ctx.actions.setPreviewBootLockedBySnapshot?.(true);

    if (await waitForPriorVmStopBeforeKernel(ctx, myGen, bootSignal)) return { aborted: true };

    const netSpec = ctx.actions.getKernelNetSpec?.({ manifestHasNet: Boolean(manifestHasNet) });
    const onKernelLog = (line) => ctx.actions.handleKernelLog?.(line, myGen);
    const onTailscale = (ev) => ctx.actions.handleTailscaleEvent?.(ev, myGen);
    const irohOpts = netSpec?.iroh
      ? {
          irohLoader: ctx.actions.getIrohLoader?.(),
          onIroh: (ev) => ctx.actions.handleIrohEvent?.(ev, myGen),
        }
      : {};

    const createKernelWithRestore = (
      restoreSource,
      { transferRestore = true, isUrlStream = false, isOpfsCache = false } = {}
    ) => {
      const pendingKernelBoot = ctx.createKernel({
        ...(wasmRes.mod ? { kernel: wasmRes.mod } : {}),
        ...(netSpec ? { net: netSpec } : {}),
        ...irohOpts,
        distro: distroSpec,
        disks: diskSpecs,
        cpus: bootCpus,
        memoryMiB: preset.memoryMiB,
        worker: true,
        transferRestore,
        shm: bootShm,
        restore: restoreSource,
        signal: bootSignal,
        log: onKernelLog,
        onTailscale,
        onProgress: (p) => {
          if (myGen !== ctx.state.bootGen || bootSignal.aborted) return;
          ctx.actions.handleKernelBootProgress?.(p, { isUrlStream, isOpfsCache });
        },
      });

      let stopRegistered = false;
      const registerStaleBootCleanup = () => {
        if (stopRegistered) return;
        stopRegistered = true;
        ctx.actions.trackVmStopPromise?.(
          pendingKernelBoot.then(
            (staleVm) => {
              if (!staleVm || ctx.state.stoppedStaleVms.has(staleVm)) return;
              ctx.state.stoppedStaleVms.add(staleVm);
              return Promise.resolve().then(() => staleVm.stop?.()).catch(() => {});
            },
            () => new Promise((r) => setTimeout(r, 50))
          )
        );
      };

      const onBootAbort = () => registerStaleBootCleanup();
      if (bootSignal.aborted) registerStaleBootCleanup();
      else bootSignal.addEventListener("abort", onBootAbort, { once: true });

      return pendingKernelBoot.then(
        (createdVm) => {
          bootSignal.removeEventListener("abort", onBootAbort);
          if (myGen !== ctx.state.bootGen || bootSignal.aborted) registerStaleBootCleanup();
          return createdVm;
        },
        (err) => {
          bootSignal.removeEventListener("abort", onBootAbort);
          if (myGen !== ctx.state.bootGen || bootSignal.aborted) registerStaleBootCleanup();
          throw err;
        }
      );
    };

    let nextVm = null;
    let vmMs = 0;
    let snapSource = "unknown";
    let snapFetchMs = 0;
    let snapDecMs = 0;
    let shouldWarmOpfsFromUrl = false;
    let tier2TriedNative = false;

    // Tier 1 warm OPFS direct worker SyncAccessHandle restore
    if (opfsRes.hit) {
      ctx.actions.setStatus?.("Restoring Phoenix VM...", "neutral", "Restoring...");
      ctx.actions.setPreviewBootState?.({
        title: "Restoring Phoenix snapshot...",
        meta: "From local cache",
        percent: null,
      });
      const tVm = performance.now();
      try {
        nextVm = await createKernelWithRestore(
          {
            kind: "opfs",
            path: opfsRes.hit.path,
            ...(expectedRawSha256 ? { sha256: expectedRawSha256 } : {}),
          },
          { isOpfsCache: true }
        );
        vmMs = Math.round(performance.now() - tVm);
        snapSource = "opfs-direct";
        snapFetchMs = opfsRes.ms;
      } catch (opfsErr) {
        if (myGen !== ctx.state.bootGen || bootSignal.aborted) return { aborted: true };
        if (isCorruptSnapshotRestoreError(opfsErr)) {
          ctx.actions.logVm?.(
            `[opfs-cache] Direct OPFS restore failed (${opfsErr?.message || opfsErr}); evicting corrupt cache and retrying from network...`
          );
          await removeCachedSnap(snapPresetCacheId, snapCacheKey);
        } else {
          ctx.actions.logVm?.(
            `[opfs-cache] Direct OPFS restore skipped (${opfsErr?.message || opfsErr}); keeping cached file and retrying from network...`
          );
        }
        if (myGen !== ctx.state.bootGen || bootSignal.aborted) return { aborted: true };
      }
    }

    // Tier 2 cold direct-to-Wasm worker HTTP streaming
    if (!nextVm && versionedNativeUrl) {
      tier2TriedNative = true;
      ctx.actions.setStatus?.(`Streaming ${presetKey}...`, "neutral", "Streaming...");
      ctx.actions.setPreviewBootState?.({ title: "Downloading VM image...", meta: "", percent: null });
      const tVm = performance.now();
      try {
        nextVm = await createKernelWithRestore(
          {
            kind: "url",
            url: versionedNativeUrl,
            ...(expectedRawSha256 ? { sha256: expectedRawSha256 } : {}),
            cache: expectedRawSha256 ? "default" : "no-cache",
          },
          { isUrlStream: true }
        );
        vmMs = Math.round(performance.now() - tVm);
        snapSource = "http-worker-stream";
        shouldWarmOpfsFromUrl = Boolean(expectedRawSha256 && isOpfsSnapCacheSupported());
      } catch (urlErr) {
        if (myGen !== ctx.state.bootGen || bootSignal.aborted) return { aborted: true };
        if (!isUrlStreamFallbackError(urlErr)) throw urlErr;
        ctx.actions.logVm?.(
          `[restore] Direct worker HTTP stream fallback (${urlErr?.message || urlErr}); using zstd worker...`
        );
      }
    }

    // Tier 3 fallback fetch plus off-main-thread zstd worker decompression
    if (!nextVm) {
      ctx.actions.setStatus?.(`Loading ${presetKey}...`, "neutral", "Loading...");
      ctx.actions.setPreviewBootState?.({ title: "Downloading VM image...", meta: "", percent: null });
      const formatMb =
        ctx.actions.formatBootMb ||
        ((bytes) => `${(Math.max(0, Number(bytes) || 0) / 1048576).toFixed(1)} MB`);
      const snapRes = await ctx.actions.acquireSnapshot(snapPresetCacheId, activeSnapCfg, {
        skipNative: tier2TriedNative,
        signal: bootSignal,
        onProgress: (ev) => {
          if (myGen !== ctx.state.bootGen || bootSignal.aborted || !ev) return;
          if (ev.stage === "download") {
            const loaded = Number(ev.loaded) || 0;
            const total = Number(ev.total) || 0;
            const pct = total > 0 ? Math.min(100, Math.round((loaded / total) * 100)) : null;
            const meta =
              total > 0
                ? `${pct}% (${formatMb(loaded)} / ${formatMb(total)})`
                : loaded > 0
                  ? formatMb(loaded)
                  : "";
            ctx.actions.setPreviewBootState?.({ title: "Downloading VM image...", meta, percent: pct });
          } else if (ev.stage === "decompress") {
            ctx.actions.setPreviewBootState?.({
              title: "Decompressing VM image...",
              meta: ev.bytes > 0 ? formatMb(ev.bytes) : "",
              percent: null,
            });
          } else if (ev.stage === "verify") {
            ctx.actions.setPreviewBootState?.({
              title: "Verifying Phoenix snapshot...",
              meta: "",
              percent: null,
            });
          }
        },
      });
      if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
        snapRes.rawSnap = null;
        return { aborted: true };
      }
      rawSnap = snapRes.rawSnap;
      snapRes.rawSnap = null;
      snapSource = snapRes.source;
      snapFetchMs = snapRes.fetchMs;
      snapDecMs = snapRes.decMs;

      if (usePersistentOpfsDisk && snapRes.shouldCacheOpfs && expectedRawSha256 && isOpfsSnapCacheSupported()) {
        ctx.actions.setPreviewBootState?.({ title: "Caching VM locally...", meta: "", percent: null });
        const activeShas = collectActiveManifestSnapShas(ctx.state.manifest);
        const byteLen = rawSnap.byteLength;
        const tW = performance.now();
        const cached = await writeCachedSnap(snapPresetCacheId, expectedRawSha256, rawSnap, {
          expectedBytes: expectedRawBytes,
          activeShas,
          onLog: (line) => ctx.actions.logVm?.(line),
          signal: bootSignal,
        });
        if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
          rawSnap = null;
          return { aborted: true };
        }
        if (cached) {
          ctx.actions.logVm?.(
            `[opfs-cache] Cached ${snapPresetCacheId} (${(byteLen / 1048576).toFixed(1)} MiB, SHA-256 verified) in ${Math.round(performance.now() - tW)} ms`
          );
        }
      }

      ctx.actions.setStatus?.("Restoring Phoenix VM...", "neutral", "Restoring...");
      ctx.actions.setPreviewBootState?.({ title: "Restoring Phoenix snapshot...", meta: "", percent: null });
      const tVm = performance.now();
      nextVm = await createKernelWithRestore(rawSnap, { transferRestore: true });
      vmMs = Math.round(performance.now() - tVm);
      rawSnap = null;
    }

    if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
      if (nextVm && !ctx.state.stoppedStaleVms.has(nextVm)) {
        ctx.state.stoppedStaleVms.add(nextVm);
        ctx.actions.trackVmStopPromise?.(Promise.resolve().then(() => nextVm.stop?.()));
      }
      return { aborted: true };
    }

    ctx.state.vm = nextVm;
    ctx.state.lastSuccessfulBootGen = myGen;
    ctx.state.activeVmState = { vm: nextVm, initDone: false };
    onVmCommitted?.(nextVm);
    ctx.actions.resetPreviewHistory?.("/");
    ctx.state.clusterManagerInstance?.setVm(nextVm);
    reconcileDataDiskPersistence(ctx, nextVm, { usePersistentOpfsDisk, shouldBootTemporary });
    attachVmProxies(ctx, nextVm);

    return {
      aborted: false,
      nextVm,
      vmMs,
      snapSource,
      snapFetchMs,
      snapDecMs,
      shouldWarmOpfsFromUrl,
      wasmLabel: wasmRes.mod ? `prepatched(${wasmRes.ms}ms)` : "bundled",
    };
  } finally {
    rawSnap = null;
  }
}
