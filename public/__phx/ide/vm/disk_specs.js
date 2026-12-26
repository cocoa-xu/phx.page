// Pure VM boot preset resolution, corrupt snapshot error classification,
// and EROFS / data disk specification builders (zero DOM or storage I/O).

import { makeSnapCacheFileName } from "./snap_cache_io.js";
import { resolveNativeSnapUrl, withVersionQuery } from "./snapshot_loader.js";
import {
  DEFAULT_PG_MAJOR,
  normalizePgMajor,
  parsePgMajor,
} from "../workspace/validators.js";

const PG_MANIFEST_ENTRIES = Object.freeze([
  { major: 17, imageKey: "postgres", altImageKey: "postgres17", topKey: "postgres", defaultDevice: "/dev/wdf" },
  { major: 18, imageKey: "postgres18", altImageKey: null, topKey: "postgres18", defaultDevice: "/dev/wdg" },
  { major: 19, imageKey: "postgres19", altImageKey: null, topKey: "postgres19", defaultDevice: "/dev/wdh" },
]);

export const DEFAULT_DATA_DISK_NAME = "phx_poc_data";
export const EPHEMERAL_DATA_DISK_NAME = "phx_poc_sandbox_ephemeral";

export function isCorruptSnapshotRestoreError(err) {
  if (!err) return false;
  const name = String(err?.name || "");
  const causeName = String(err?.cause?.name || "");
  if (
    name === "AbortError" ||
    causeName === "AbortError" ||
    name === "NoModificationAllowedError" ||
    causeName === "NoModificationAllowedError" ||
    name === "RangeError"
  ) {
    return false;
  }
  const msg = `${err?.message || err || ""} ${err?.cause?.message || ""}`.toLowerCase();
  if (
    msg.includes("aborted") ||
    msg.includes("nomodificationallowed") ||
    msg.includes("out of memory") ||
    msg.includes("cannot allocate") ||
    msg.includes("could not allocate") ||
    msg.includes("createsyncaccesshandle")
  ) {
    return false;
  }
  return (
    msg.includes("not an unkernel snapshot") ||
    msg.includes("not a kernel snapshot") ||
    msg.includes("bad magic") ||
    msg.includes("magic") ||
    msg.includes("sha256") ||
    msg.includes("unexpected end") ||
    msg.includes("eof") ||
    msg.includes("trailing data") ||
    msg.includes("truncated") ||
    msg.includes("invalid header") ||
    msg.includes("corrupt") ||
    msg.includes("malformed") ||
    msg.includes("invalid snapshot")
  );
}

export function isUrlStreamFallbackError(err) {
  if (!err) return false;
  const errMsg = `${err?.message || err || ""} ${err?.cause?.message || ""}`.toLowerCase();
  return (
    errMsg.includes("not an unkernel snapshot") ||
    errMsg.includes("not a kernel snapshot") ||
    errMsg.includes("bad magic") ||
    errMsg.includes("magic") ||
    errMsg.includes("invalid header") ||
    errMsg.includes("truncated or invalid header") ||
    errMsg.includes("unexpected end of data") ||
    errMsg.includes("<!doctype") ||
    errMsg.includes("<html") ||
    errMsg.includes("text/html") ||
    errMsg.includes("http 403") ||
    errMsg.includes("http 404") ||
    errMsg.includes("http 405") ||
    errMsg.includes("http 406") ||
    errMsg.includes("http 415") ||
    errMsg.includes("http 501") ||
    errMsg.includes("failed to fetch") ||
    errMsg.includes("networkerror") ||
    errMsg.includes("load failed")
  );
}

export function getCdpConfigFromManifest(manifest) {
  const top = manifest?.cdpHeadless || null;
  const img = manifest?.images?.cdpHeadless || null;
  if (!top && !img) return null;
  return {
    url: img?.url || top?.url || null,
    sha256: img?.sha256 || top?.sha256 || undefined,
    bytes: img?.bytes || top?.bytes || null,
    device: top?.device || img?.device || "/dev/wde",
  };
}

export function getPostgresVersionsFromManifest(manifest) {
  const versions = [];
  const byMajor = Object.create(null);
  for (const spec of PG_MANIFEST_ENTRIES) {
    const top = manifest?.[spec.topKey] || null;
    const img =
      manifest?.images?.[spec.imageKey] ||
      (spec.altImageKey ? manifest?.images?.[spec.altImageKey] : null) ||
      null;
    const url = img?.url || top?.url || null;
    if (!url) continue;
    const entry = {
      major: spec.major,
      url,
      sha256: img?.sha256 || top?.sha256 || undefined,
      bytes: img?.bytes || top?.bytes || null,
      device: top?.device || img?.device || spec.defaultDevice,
    };
    versions.push(entry);
    byMajor[spec.major] = entry;
  }
  const defaultPgMajor = normalizePgMajor(manifest?.defaultPgMajor, DEFAULT_PG_MAJOR);
  return {
    versions,
    byMajor,
    majors: versions.map((v) => v.major),
    defaultPgMajor,
  };
}

export function getPostgresConfigFromManifest(manifest, major = null) {
  const requestedMajor = parsePgMajor(major);
  if (requestedMajor !== null) {
    return getPostgresVersionsFromManifest(manifest).byMajor[requestedMajor] || null;
  }
  const top = manifest?.postgres || null;
  const img = manifest?.images?.postgres || null;
  if (top || img) {
    return {
      major: 17,
      url: img?.url || top?.url || null,
      sha256: img?.sha256 || top?.sha256 || undefined,
      bytes: img?.bytes || top?.bytes || null,
      device: top?.device || img?.device || "/dev/wdf",
    };
  }
  const info = getPostgresVersionsFromManifest(manifest);
  return info.byMajor[info.defaultPgMajor] || info.versions[info.versions.length - 1] || null;
}

export function resolveBootPresetConfig({
  presetKey,
  manifest,
  crossOriginIsolated = false,
  usePersistentOpfsDisk = false,
  effectiveForceTemporary = false,
  sandboxStorageLocked = false,
  lastDbPref = null,
  lastPgMajorPref = null,
  requestedPgMajor = null,
  clusterJoinPrefersPg = false,
  manifestBaseUrl = null,
  currentOrigin = null,
} = {}) {
  const preset = manifest?.presets?.[presetKey] || null;
  if (!preset) return null;

  const isNoSab = presetKey === "1c-1g" || !crossOriginIsolated || preset.shm === false;
  const bootCpus = isNoSab ? 1 : preset.cpus;
  const bootShm = isNoSab ? false : preset.shm ?? true;
  const wantSmp = bootCpus > 1;
  const cdpCfg = getCdpConfigFromManifest(manifest);
  const pgVersionsInfo = getPostgresVersionsFromManifest(manifest);
  const pgCfg = getPostgresConfigFromManifest(manifest);
  const hasAnyPg = Boolean(pgVersionsInfo.versions.length > 0 || pgCfg?.url);

  const preferredPgMajor = normalizePgMajor(
    requestedPgMajor ?? lastPgMajorPref ?? pgVersionsInfo.defaultPgMajor,
    pgVersionsInfo.defaultPgMajor
  );
  const availablePgMajors = pgVersionsInfo.majors;
  const bootedPgMajor =
    availablePgMajors.length === 0 || availablePgMajors.includes(preferredPgMajor)
      ? preferredPgMajor
      : availablePgMajors.includes(pgVersionsInfo.defaultPgMajor)
        ? pgVersionsInfo.defaultPgMajor
        : availablePgMajors[availablePgMajors.length - 1];

  // Keep stable OPFS disk name "phx_poc_data" so unkernel grows 4 GiB to 8 GiB in-place safely
  const dataDiskBytes =
    typeof manifest?.dataDiskBytes === "number" && manifest.dataDiskBytes > 0
      ? manifest.dataDiskBytes
      : typeof manifest?.images?.dataDisk?.bytes === "number" && manifest.images.dataDisk.bytes > 0
        ? manifest.images.dataDisk.bytes
        : hasAnyPg
          ? 8 * 1024 * 1024 * 1024
          : 4 * 1024 * 1024 * 1024;
  const dataDiskName =
    typeof manifest?.dataDiskName === "string" && manifest.dataDiskName.trim()
      ? manifest.dataDiskName.trim()
      : DEFAULT_DATA_DISK_NAME;

  const pgPrebootShaValid =
    typeof preset.postgres?.rawSha256 === "string" &&
    /^[a-f0-9]{64}$/i.test(preset.postgres.rawSha256.trim());
  const usePgPreboot = Boolean(
    !effectiveForceTemporary &&
      !sandboxStorageLocked &&
      (clusterJoinPrefersPg || lastDbPref === "postgres") &&
      hasAnyPg &&
      preset.postgres &&
      typeof preset.postgres.url === "string" &&
      preset.postgres.url.length > 0 &&
      pgPrebootShaValid
  );
  const activeSnapCfg = usePgPreboot
    ? {
        cpus: preset.cpus,
        memoryMiB: preset.memoryMiB,
        shm: preset.shm,
        label: preset.label,
        url: preset.postgres.url,
        rawUrl: preset.postgres.rawUrl || undefined,
        sha256: preset.postgres.sha256 || undefined,
        rawSha256: preset.postgres.rawSha256 || undefined,
        rawBytes: preset.postgres.rawBytes,
        net: preset.postgres.net,
      }
    : preset;
  const manifestHasNet = Boolean(activeSnapCfg?.net ?? preset?.net ?? manifest?.net);
  const snapPresetCacheId = usePgPreboot ? `${presetKey}-pg` : presetKey;
  const bootedDbEngine = usePgPreboot ? "postgres" : "sqlite";

  const rawSnapShaCandidate =
    typeof activeSnapCfg.rawSha256 === "string" ? activeSnapCfg.rawSha256.trim().toLowerCase() : "";
  const hasValidRawSnapSha = /^[a-f0-9]{64}$/.test(rawSnapShaCandidate);
  const expectedRawSha256 = hasValidRawSnapSha ? rawSnapShaCandidate : null;
  const snapCacheKey = expectedRawSha256 || "";
  const activeSnapFileName = makeSnapCacheFileName(snapPresetCacheId, snapCacheKey);
  const expectedRawBytes =
    typeof activeSnapCfg.rawBytes === "number" && activeSnapCfg.rawBytes > 0
      ? activeSnapCfg.rawBytes
      : null;
  const baseNativeUrl = resolveNativeSnapUrl(activeSnapCfg, {
    manifestBaseUrl,
    currentOrigin,
  });
  const versionedNativeUrl = baseNativeUrl ? withVersionQuery(baseNativeUrl, snapCacheKey) : null;

  return {
    preset,
    isNoSab,
    bootCpus,
    bootShm,
    wantSmp,
    cdpCfg,
    pgCfg,
    pgVersions: pgVersionsInfo.versions,
    pgVersionsByMajor: pgVersionsInfo.byMajor,
    defaultPgMajor: pgVersionsInfo.defaultPgMajor,
    bootedPgMajor,
    dataDiskBytes,
    dataDiskName,
    usePgPreboot,
    activeSnapCfg,
    snapPresetCacheId,
    bootedDbEngine,
    expectedRawSha256,
    snapCacheKey,
    activeSnapFileName,
    expectedRawBytes,
    versionedNativeUrl,
    manifestHasNet,
  };
}

export function buildBootDiskSpecs({
  manifest,
  usePersistentOpfsDisk = false,
  dataDiskName = DEFAULT_DATA_DISK_NAME,
  dataDiskBytes = 4 * 1024 * 1024 * 1024,
  cdpCfg = null,
  pgCfg = null,
  pgVersions = null,
} = {}) {
  const dataDiskSpec = usePersistentOpfsDisk
    ? {
        kind: "data",
        template: "bundled",
        backend: "opfs",
        name: dataDiskName,
        size: dataDiskBytes,
        optional: true,
      }
    : {
        kind: "data",
        template: "bundled",
        backend: "idb",
        mode: "snapshot",
        snapshotLimit: -1,
        name: EPHEMERAL_DATA_DISK_NAME,
        size: dataDiskBytes,
      };

  // Zero-probe lazyOpen true on all read-only HTTP EROFS disks; never append ?v= to EROFS URLs
  const debianImg = manifest.images.debian;
  const livemdImg = manifest.images.livemdRuntime;
  const phxPocImg = manifest.images.phxPoc;
  const distroSpec = {
    kind: "http",
    url: debianImg.url,
    readOnly: true,
    sha256: debianImg.sha256,
    prefetch: false,
    ...(typeof debianImg.bytes === "number" && debianImg.bytes > 0 && debianImg.identity
      ? { size: debianImg.bytes, identity: debianImg.identity, lazyOpen: true }
      : {}),
  };

  // Deterministic fixed order: postgres (17 -> /dev/wdf), postgres18 (18 -> /dev/wdg), postgres19 (19 -> /dev/wdh)
  const manifestPgVersions = Array.isArray(pgVersions)
    ? pgVersions
    : getPostgresVersionsFromManifest(manifest).versions;
  const pgDiskEntries =
    manifestPgVersions.length > 0
      ? manifestPgVersions
      : pgCfg?.url
        ? [{ major: 17, ...pgCfg }]
        : [];

  const pgDiskSpecs = pgDiskEntries
    .filter((entry) => Boolean(entry?.url))
    .sort((a, b) => (Number(a.major) || 0) - (Number(b.major) || 0))
    .map((entry) => ({
      kind: "http",
      url: entry.url,
      readOnly: true,
      sha256: entry.sha256,
      ...(typeof entry.bytes === "number" && entry.bytes > 0 && entry.sha256
        ? { size: entry.bytes, lazyOpen: true }
        : {}),
    }));

  const diskSpecs = [
    {
      kind: "http",
      url: livemdImg.url,
      readOnly: true,
      sha256: livemdImg.sha256,
      ...(typeof livemdImg.bytes === "number" && livemdImg.bytes > 0 && livemdImg.sha256
        ? { size: livemdImg.bytes, lazyOpen: true }
        : {}),
    },
    {
      kind: "http",
      url: phxPocImg.url,
      readOnly: true,
      sha256: phxPocImg.sha256,
      ...(typeof phxPocImg.bytes === "number" && phxPocImg.bytes > 0 && phxPocImg.sha256
        ? { size: phxPocImg.bytes, lazyOpen: true }
        : {}),
    },
    dataDiskSpec,
    ...(cdpCfg?.url
      ? [
          {
            kind: "http",
            url: cdpCfg.url,
            readOnly: true,
            sha256: cdpCfg.sha256,
            ...(typeof cdpCfg.bytes === "number" && cdpCfg.bytes > 0 && cdpCfg.sha256
              ? { size: cdpCfg.bytes, lazyOpen: true }
              : {}),
          },
        ]
      : []),
    ...pgDiskSpecs,
  ];

  return { dataDiskSpec, distroSpec, diskSpecs };
}
