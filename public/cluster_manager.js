// ============================================================================
// phx.page Post-Quantum Cluster Manager (Control Plane, Router & Enrollment)
// ============================================================================
// Orchestrates multi-tab Phoenix browser clusters with CNSA 2.0 ML-DSA-87
// identity, MLKEM1024-P384 + PSK enrollment handshakes with mandatory 6-char
// SAS confirmation and delivery ack, signed Blue/Green & A/B routing policies,
// signed monotonic viewerKeyPolicy, monotonic revocation, offline manual
// CSR/Cert fallback, Web Lock single-node ownership, and P2pHost integration.

import {
  CLUSTER_ID_RE,
  NODE_ID_RE,
  ML_DSA_87_PUB_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  VALID_NODE_SLOTS,
  isValidTag,
  base64UrlToBytes,
  bytesToBase64Url,
  randomBytes,
  sha512Hex,
  deriveNodeId,
  generateClusterRoot,
  generateNodeIdentity,
  generateEnrollmentSecret,
  signNodeCertificate,
  verifyNodeCertificate,
  signChallenge,
  signRevocationList,
  verifyRevocationList,
  signRoutingPolicy,
  verifyRoutingPolicy,
  signTagRebaseCmd,
  verifyTagRebaseCmd,
  getEffectiveNodeVariant,
  signViewerKeyPolicy,
  verifyViewerKeyPolicy,
  signEnrollOpenProof,
  PqcHandshakeInitiator,
  PqcHandshakeResponder,
  buildClusterShareUrl,
  buildEnrollmentUrl,
  parseEnrollmentLocation,
  createSlotEnvEpochAuth,
} from "./cluster_crypto.js";
import { CODE_SYNC_ROLES, createCodeSyncEngine } from "./cluster_code_sync.js";

import {
  DEFAULT_ICE_SERVERS,
  mergeIceServers,
  encodeChunkedFrames,
  decodeFrame,
  ChunkReassembler,
  sendFramesWithBackpressure,
} from "./p2p_protocol.js";

import { renderQrSvg } from "./qr_svg.js";
import { getDefaultClusterStore } from "./cluster_store.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

const ENROLL_FRAME_JSON = 0x20;
const ENROLL_FRAME_AEAD = 0x21;
const MAX_ENROLL_FRAME_BYTES = 256 * 1024;
const CONTROL_CERT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const CONTROL_CERT_RENEW_WINDOW_MS = 24 * 60 * 60 * 1000;
const CERT_RENEW_RETRY_BACKOFF_MS = 5 * 60 * 1000;
const CERT_UPDATE_ACK_TIMEOUT_MS = 15_000;
const MEMBER_CERT_RENEW_WINDOW_MS = 24 * 60 * 60 * 1000;
const CERT_NOT_BEFORE_BACKDATE_MS = 5 * 60 * 1000;
const DEFAULT_MEMBER_CERT_DAYS = 30;
const MAX_TIMER_DELAY_MS = 2_147_483_647;
const DEFAULT_ENROLL_TTL_MS = 300_000;
const DEFAULT_ENROLL_ACK_TIMEOUT_MS = 8_000;
const CLUSTER_PING_INTERVAL_MS = 25_000;
const CLUSTER_CONNECT_TIMEOUT_MS = 15_000;
const CLUSTER_RECONNECT_DELAYS_MS = Object.freeze([2000, 5000, 10000, 15000]);
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F]/;
const CLUSTER_BASE_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function normalizeClusterShareBaseHost(raw) {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed || trimmed.length > 220 || !CLUSTER_BASE_HOST_RE.test(trimmed)) {
    return "";
  }
  return trimmed;
}

export const MANUAL_CSR_FORMAT = "phx.cluster.csr/1";
export const MANUAL_CERT_BUNDLE_FORMAT = "phx.cluster.cert-bundle/1";

function canRoleServeWeb(role) {
  return role === "web" || role === "control";
}

// ----------------------------------------------------------------------------
// Shared Wire Contract Knock Derivations (Exact Parity with Signal Worker)
// ----------------------------------------------------------------------------

export function computeClusterViewerKnockToken(clusterId, viewerKey) {
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid clusterId for viewer knock token");
  }
  if (typeof viewerKey !== "string" || viewerKey.length < 16 || CONTROL_CHAR_RE.test(viewerKey)) {
    throw new Error("Invalid viewerKey for viewer knock token");
  }
  return sha512Hex(`phx-cluster-knock-token-v1:${clusterId}:${viewerKey}`);
}

export function computeClusterViewerKnockHash(clusterId, viewerKey) {
  const token = computeClusterViewerKnockToken(clusterId, viewerKey);
  return sha512Hex(`phx-cluster-knock-hash-v1:${token}`);
}

export function computeEnrollKnockToken(enrollSecret) {
  if (typeof enrollSecret !== "string" || enrollSecret.length < 16 || CONTROL_CHAR_RE.test(enrollSecret)) {
    throw new Error("Invalid enrollSecret for enrollment knock token");
  }
  return sha512Hex(`phx-enroll-knock-token-v1:${enrollSecret}`);
}

export function computeEnrollKnockHash(enrollSecret) {
  const token = computeEnrollKnockToken(enrollSecret);
  return sha512Hex(`phx-enroll-knock-hash-v1:${token}`);
}

// ----------------------------------------------------------------------------
// ISO/IEC 18004 QR Fallback for Versions 11..15 (Long Enrollment URLs > 271B)
// ----------------------------------------------------------------------------

const EXT_QR_SPECS = Object.freeze([
  { v: 11, totalCodewords: 404, align: [6, 30, 54], blocks: 4, ecPerBlock: 20 },
  { v: 12, totalCodewords: 466, align: [6, 32, 58], blocks: 4, ecPerBlock: 24 },
  { v: 13, totalCodewords: 532, align: [6, 34, 62], blocks: 4, ecPerBlock: 26 },
  { v: 14, totalCodewords: 581, align: [6, 26, 46, 66], blocks: 4, ecPerBlock: 30 },
  { v: 15, totalCodewords: 655, align: [6, 26, 48, 70], blocks: 6, ecPerBlock: 22 },
]);

const QR_GF_EXP = new Uint8Array(512);
const QR_GF_LOG = new Uint8Array(256);
{
  let x = 1;
  for (let i = 0; i < 255; i++) {
    QR_GF_EXP[i] = x;
    QR_GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) QR_GF_EXP[i] = QR_GF_EXP[i - 255];
}

function qrGfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return QR_GF_EXP[QR_GF_LOG[a] + QR_GF_LOG[b]];
}

function qrRsRemainder(dataBytes, ecLen) {
  let gen = new Uint8Array([1]);
  for (let i = 0; i < ecLen; i++) {
    const root = QR_GF_EXP[i];
    const next = new Uint8Array(gen.length + 1);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= qrGfMul(gen[j], root);
    }
    gen = next;
  }
  const rem = new Uint8Array(ecLen);
  for (let i = 0; i < dataBytes.length; i++) {
    const factor = dataBytes[i] ^ rem[0];
    for (let j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1];
    rem[ecLen - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecLen; j++) rem[j] ^= qrGfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function encodeExtendedQrMatrix(text) {
  const payload = utf8Enc.encode(text);
  let chosen = null;
  for (const spec of EXT_QR_SPECS) {
    const dataCodewords = spec.totalCodewords - spec.blocks * spec.ecPerBlock;
    const capBytes = Math.floor((dataCodewords * 8 - 20) / 8);
    if (payload.length <= capBytes) {
      chosen = { spec, dataCodewords };
      break;
    }
  }
  if (!chosen) {
    throw new RangeError(`QR payload exceeds Version 15 capacity (${payload.length} bytes)`);
  }
  const { spec, dataCodewords } = chosen;
  const bits = [];
  const pushBits = (val, count) => {
    for (let i = count - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(payload.length, 16);
  for (let i = 0; i < payload.length; i++) pushBits(payload[i], 8);
  const totalDataBits = dataCodewords * 8;
  const term = Math.min(4, totalDataBits - bits.length);
  for (let i = 0; i < term; i++) bits.push(0);
  while (bits.length % 8 !== 0) bits.push(0);

  const dataCw = new Uint8Array(dataCodewords);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    dataCw[i] = b;
  }
  let pad = 0;
  for (let i = byteCount; i < dataCodewords; i++) {
    dataCw[i] = pad === 0 ? 0xec : 0x11;
    pad ^= 1;
  }

  const numLong = spec.totalCodewords % spec.blocks;
  const numShort = spec.blocks - numLong;
  const shortData = Math.floor(spec.totalCodewords / spec.blocks) - spec.ecPerBlock;
  const blocks = [];
  let off = 0;
  for (let b = 0; b < spec.blocks; b++) {
    const len = shortData + (b >= numShort ? 1 : 0);
    const slice = dataCw.subarray(off, off + len);
    off += len;
    blocks.push({ data: slice, ec: qrRsRemainder(slice, spec.ecPerBlock) });
  }
  const interleaved = new Uint8Array(spec.totalCodewords);
  let outIdx = 0;
  const maxLen = shortData + (numLong > 0 ? 1 : 0);
  for (let i = 0; i < maxLen; i++) {
    for (let b = 0; b < spec.blocks; b++) {
      if (i < blocks[b].data.length) interleaved[outIdx++] = blocks[b].data[i];
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (let b = 0; b < spec.blocks; b++) interleaved[outIdx++] = blocks[b].ec[i];
  }

  const size = 17 + spec.v * 4;
  const base = new Uint8Array(size * size);
  const isFn = new Uint8Array(size * size);
  const setFn = (r, c, dark) => {
    const idx = r * size + c;
    base[idx] = dark ? 1 : 0;
    isFn[idx] = 1;
  };
  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }
  const drawFinder = (top, left) => {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const r = top + dy;
        const c = left + dx;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const dist = Math.max(Math.abs(dy - 3), Math.abs(dx - 3));
        setFn(r, c, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  const last = spec.align.length - 1;
  for (let i = 0; i <= last; i++) {
    for (let j = 0; j <= last; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
      const cy = spec.align[i];
      const cx = spec.align[j];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cy + dy, cx + dx, Math.max(Math.abs(dy), Math.abs(dx)) !== 1);
        }
      }
    }
  }
  for (let i = 0; i <= 5; i++) setFn(i, 8, false);
  setFn(7, 8, false);
  setFn(8, 8, false);
  setFn(8, 7, false);
  for (let i = 0; i <= 5; i++) setFn(8, i, false);
  for (let i = 0; i < 8; i++) setFn(8, size - 1 - i, false);
  for (let i = 0; i < 7; i++) setFn(size - 1 - i, 8, false);
  setFn(size - 8, 8, true);

  let vRem = spec.v;
  for (let i = 0; i < 12; i++) vRem = (vRem << 1) ^ ((vRem >>> 11) * 0x1f25);
  const vBits = (spec.v << 12) | vRem;
  for (let i = 0; i < 18; i++) {
    const bit = ((vBits >>> i) & 1) !== 0;
    const a = Math.floor(i / 3);
    const b = size - 11 + (i % 3);
    setFn(a, b, bit);
    setFn(b, a, bit);
  }

  let bitIdx = 0;
  const totalBits = interleaved.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        const idx = r * size + c;
        if (isFn[idx]) continue;
        let dark = 0;
        if (bitIdx < totalBits) {
          dark = (interleaved[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx++;
        }
        base[idx] = dark;
      }
    }
    upward = !upward;
  }

  const modules = new Uint8Array(base);
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      const idx = r * size + c;
      if (!isFn[idx] && (r + c) % 2 === 0) modules[idx] ^= 1;
    }
  }
  const fmtData = (0b01 << 3) | 0;
  let fmtRem = fmtData;
  for (let i = 0; i < 10; i++) fmtRem = (fmtRem << 1) ^ ((fmtRem >>> 9) * 0x537);
  const fmtBits = ((fmtData << 10) | fmtRem) ^ 0x5412;
  const setBit = (r, c, bIdx) => { modules[r * size + c] = (fmtBits >>> bIdx) & 1; };
  for (let i = 0; i <= 5; i++) setBit(i, 8, i);
  setBit(7, 8, 6);
  setBit(8, 8, 7);
  setBit(8, 7, 8);
  for (let i = 9; i < 15; i++) setBit(8, 14 - i, i);
  for (let i = 0; i < 8; i++) setBit(8, size - 1 - i, i);
  for (let i = 8; i < 15; i++) setBit(size - 15 + i, 8, i);
  modules[(size - 8) * size + 8] = 1;

  return { size, modules };
}

export function renderClusterQrSvg(
  text,
  {
    size = 184,
    fg = "#09090b",
    bg = "#ffffff",
    quietZone = 4,
    doc = typeof document !== "undefined" ? document : null,
    ariaLabel = "Cluster QR code",
  } = {}
) {
  if (!doc || typeof doc.createElementNS !== "function") {
    return null;
  }
  try {
    const svg = renderQrSvg(text, { size, fg, bg, quietZone, doc });
    svg.setAttribute("aria-label", ariaLabel);
    return svg;
  } catch (err) {
    if (!(err instanceof RangeError)) {
      throw err;
    }
  }

  const { size: qrSize, modules } = encodeExtendedQrMatrix(text);
  const qz = Number.isInteger(quietZone) && quietZone >= 0 ? quietZone : 4;
  const total = qrSize + qz * 2;
  const px = Number.isFinite(size) && size > 0 ? Math.round(size) : 184;

  const pathParts = [];
  for (let r = 0; r < qrSize; r++) {
    let c = 0;
    while (c < qrSize) {
      if (!modules[r * qrSize + c]) {
        c++;
        continue;
      }
      const start = c;
      while (c < qrSize && modules[r * qrSize + c]) c++;
      const runLen = c - start;
      pathParts.push(`M${start + qz} ${r + qz}h${runLen}v1h-${runLen}z`);
    }
  }

  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("xmlns", SVG_NS);
  svg.setAttribute("width", String(px));
  svg.setAttribute("height", String(px));
  svg.setAttribute("viewBox", `0 0 ${total} ${total}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", ariaLabel);
  svg.setAttribute("shape-rendering", "crispEdges");

  const rect = doc.createElementNS(SVG_NS, "rect");
  rect.setAttribute("x", "0");
  rect.setAttribute("y", "0");
  rect.setAttribute("width", String(total));
  rect.setAttribute("height", String(total));
  rect.setAttribute("fill", String(bg));

  const path = doc.createElementNS(SVG_NS, "path");
  path.setAttribute("d", pathParts.join(""));
  path.setAttribute("fill", String(fg));

  svg.appendChild(rect);
  svg.appendChild(path);
  return svg;
}

// ----------------------------------------------------------------------------
// Weight Normalization & URL Helpers
// ----------------------------------------------------------------------------

export function normalizeAbWeights(rawWeights = {}) {
  const keys = [];
  for (const variant of ["blue", "green", "canary", "primary"]) {
    if (Object.prototype.hasOwnProperty.call(rawWeights, variant)) {
      keys.push(variant);
    }
  }
  if (!keys.includes("blue") && !keys.includes("green") && keys.length === 0) {
    return { blue: 100, green: 0 };
  }
  const cleaned = keys.map((k) => {
    const n = Number(rawWeights[k]);
    return { key: k, raw: Number.isFinite(n) && n > 0 ? n : 0 };
  });
  const totalRaw = cleaned.reduce((acc, x) => acc + x.raw, 0);
  if (totalRaw <= 0) {
    const out = {};
    for (const { key } of cleaned) out[key] = 0;
    if (Object.prototype.hasOwnProperty.call(out, "blue")) out.blue = 100;
    else out[cleaned[0].key] = 100;
    return out;
  }

  const scaled = cleaned.map((x) => {
    const exact = (x.raw / totalRaw) * 100;
    const floor = Math.floor(exact);
    return { key: x.key, floor, rem: exact - floor };
  });
  let sum = scaled.reduce((acc, x) => acc + x.floor, 0);
  const byRem = [...scaled].sort((a, b) => b.rem - a.rem);
  let idx = 0;
  while (sum < 100 && idx < byRem.length) {
    byRem[idx].floor += 1;
    sum += 1;
    idx += 1;
  }

  const out = {};
  for (const item of scaled) {
    out[item.key] = item.floor;
  }
  return out;
}

function buildWsUrl(baseUrl, params) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) {
    throw new Error("Signaling URL is required");
  }
  const baseHref =
    typeof globalThis.location !== "undefined" && typeof globalThis.location?.href === "string"
      ? globalThis.location.href
      : undefined;
  const u = new URL(baseUrl.trim(), baseHref);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`Unsupported signaling protocol (${u.protocol})`);
  }
  u.search = "";
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      u.searchParams.set(k, String(v));
    }
  }
  return u.toString();
}

function defaultSignalUrl() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  if (typeof cfg.signalUrl === "string" && cfg.signalUrl.trim()) {
    return cfg.signalUrl.trim();
  }
  if (typeof window !== "undefined" && window.location) {
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    return `${proto}//${window.location.host}/__signal`;
  }
  return "ws://localhost:8080/__signal";
}

function defaultShareOrigin() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  if (typeof cfg.shareOrigin === "string" && cfg.shareOrigin.trim()) {
    return cfg.shareOrigin.trim().replace(/\/+$/, "");
  }
  if (typeof window !== "undefined" && window.location?.origin) {
    return window.location.origin.replace(/\/+$/, "");
  }
  return "https://live.phx.page";
}

function defaultClusterShareBaseHost() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  return normalizeClusterShareBaseHost(cfg.clusterShareBaseHost);
}

function defaultIdeOrigin() {
  if (typeof window !== "undefined" && window.location?.origin) {
    return window.location.origin.replace(/\/+$/, "");
  }
  return "https://phx.page";
}

function validateLabelOrFallback(label, fallback) {
  const s = typeof label === "string" ? label.trim() : "";
  if (s.length >= 1 && s.length <= 64 && !CONTROL_CHAR_RE.test(s)) {
    return s;
  }
  return fallback;
}

// ----------------------------------------------------------------------------
// Chunked DataChannel Framing for Enrollment PQC Handshake & AEAD Payloads
// ----------------------------------------------------------------------------

function attachEnrollmentFramer(dc, onMessage, onError) {
  const reassemblers = new Map();
  let nextStreamId = 1;

  const handleRaw = (raw) => {
    try {
      const frame = decodeFrame(raw);
      if (frame.type !== ENROLL_FRAME_JSON && frame.type !== ENROLL_FRAME_AEAD) {
        throw new Error(`Unexpected enrollment frame type (${frame.type})`);
      }
      let entry = reassemblers.get(frame.streamId);
      if (!entry) {
        entry = {
          type: frame.type,
          reasm: new ChunkReassembler(MAX_ENROLL_FRAME_BYTES),
        };
        reassemblers.set(frame.streamId, entry);
      } else if (entry.type !== frame.type) {
        reassemblers.delete(frame.streamId);
        throw new Error("Mismatched enrollment frame type on stream");
      }
      const full = entry.reasm.push(frame.payload, frame.fin);
      if (!full) return;
      reassemblers.delete(frame.streamId);
      if (entry.type === ENROLL_FRAME_JSON) {
        const obj = JSON.parse(utf8Dec.decode(full));
        onMessage({ kind: "json", data: obj });
      } else {
        onMessage({ kind: "aead", bytes: full });
      }
    } catch (err) {
      onError?.(err);
    }
  };

  dc.onmessage = (ev) => handleRaw(ev?.data ?? ev);

  return {
    async sendJson(obj) {
      const bytes = utf8Enc.encode(JSON.stringify(obj));
      const frames = encodeChunkedFrames(ENROLL_FRAME_JSON, nextStreamId++, bytes);
      await sendFramesWithBackpressure(dc, frames);
    },
    async sendAead(aeadBytes) {
      const frames = encodeChunkedFrames(ENROLL_FRAME_AEAD, nextStreamId++, aeadBytes);
      await sendFramesWithBackpressure(dc, frames);
    },
  };
}

function waitForDcDrain(dc, timeoutMs) {
  if (!dc || dc.readyState !== "open" || (dc.bufferedAmount || 0) === 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearInterval(poll);
      clearTimeout(timer);
      resolve();
    };
    const poll = setInterval(() => {
      if (!dc || dc.readyState !== "open" || (dc.bufferedAmount || 0) === 0) finish();
    }, 25);
    poll.unref?.();
    const timer = setTimeout(finish, Math.max(50, timeoutMs));
    timer.unref?.();
  });
}

// ----------------------------------------------------------------------------
// Cluster Manager Factory
// ----------------------------------------------------------------------------

export function createClusterManager({
  signalUrl = null,
  shareOrigin = null,
  clusterShareBaseHost = null,
  ideOrigin = null,
  store = null,
  createP2pHost = null,
  createClusterMesh = null,
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
  locksImpl = null,
  onStateChange = null,
  onEnrollmentApprovalRequest = null,
  onClusterPgChange = null,
  onSlotEnvChange = null,
  onStatusLog = null,
  doc = null,
  useSubdomain = false,
  approvalMode = "open",
  deferBeamBootstrap = false,
  controlCertTtlMs = CONTROL_CERT_TTL_MS,
  controlCertRenewWindowMs = CONTROL_CERT_RENEW_WINDOW_MS,
  certRenewRetryDelayMs = CERT_RENEW_RETRY_BACKOFF_MS,
  certUpdateAckTimeoutMs = CERT_UPDATE_ACK_TIMEOUT_MS,
  now = null,
  pingIntervalMs = CLUSTER_PING_INTERVAL_MS,
  connectTimeoutMs = CLUSTER_CONNECT_TIMEOUT_MS,
  reconnectDelaysMs = CLUSTER_RECONNECT_DELAYS_MS,
  enrollAckTimeoutMs = DEFAULT_ENROLL_ACK_TIMEOUT_MS,
} = {}) {
  const vault = store || getDefaultClusterStore();
  const currentTimeMs = () => (typeof now === "function" ? now() : Date.now());
  const resolvedControlCertTtlMs =
    Number.isFinite(controlCertTtlMs) && controlCertTtlMs > 0
      ? controlCertTtlMs
      : CONTROL_CERT_TTL_MS;
  const resolvedControlCertRenewWindowMs =
    Number.isFinite(controlCertRenewWindowMs) && controlCertRenewWindowMs > 0
      ? controlCertRenewWindowMs
      : CONTROL_CERT_RENEW_WINDOW_MS;
  const resolvedCertRenewRetryDelayMs =
    Number.isFinite(certRenewRetryDelayMs) && certRenewRetryDelayMs > 0
      ? certRenewRetryDelayMs
      : CERT_RENEW_RETRY_BACKOFF_MS;
  const resolvedCertUpdateAckTimeoutMs =
    Number.isFinite(certUpdateAckTimeoutMs) && certUpdateAckTimeoutMs > 0
      ? certUpdateAckTimeoutMs
      : CERT_UPDATE_ACK_TIMEOUT_MS;
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
  const webLocks =
    locksImpl ||
    (typeof globalThis.navigator !== "undefined" && globalThis.navigator?.locks
      ? globalThis.navigator.locks
      : null);

  const resolvedSignalUrl = () => signalUrl || defaultSignalUrl();
  const resolvedShareOrigin = () => (shareOrigin || defaultShareOrigin()).replace(/\/+$/, "");
  const resolvedClusterShareBaseHost = () => {
    if (clusterShareBaseHost !== null && clusterShareBaseHost !== undefined) {
      return normalizeClusterShareBaseHost(clusterShareBaseHost);
    }
    return defaultClusterShareBaseHost();
  };
  const resolvedIdeOrigin = () => (ideOrigin || defaultIdeOrigin()).replace(/\/+$/, "");
  const resolvedDoc = () => doc || (typeof document !== "undefined" ? document : null);

  function formatClusterShareUrl(clusterId, viewerKey, { variant = null, useSubdomain: subOpt } = {}) {
    const baseHost = resolvedClusterShareBaseHost();
    if (baseHost && subOpt !== false) {
      return buildClusterShareUrl(`https://${baseHost}`, clusterId, viewerKey, {
        useSubdomain: true,
        variant: variant || null,
      });
    }
    return buildClusterShareUrl(resolvedShareOrigin(), clusterId, viewerKey, {
      useSubdomain: Boolean(subOpt ?? useSubdomain),
      variant: variant || null,
    });
  }

  let cachedClusters = [];
  let activeClusterId = null;
  let activeNodeId = null;
  let connectionState = "offline"; // "offline" | "connecting" | "connected" | "error"
  let lastError = null;
  let serveWebFlag = true;
  let localDraining = false;
  let liveNodes = [];
  let activeIceServers = DEFAULT_ICE_SERVERS;
  let currentApprovalMode = approvalMode === "approval" ? "approval" : "open";
  let activePeers = [];
  let pendingPeers = [];

  let clusterWs = null;
  let clusterPingTimer = null;
  let clusterConnectTimer = null;
  let clusterReconnectTimer = null;
  let certRenewTimer = null;
  let certUpdateAckTimer = null;
  let pendingCertUpdateExpiresAt = 0;
  let pendingCertUpdatePrevExpiresAt = 0;
  let pendingCertUpdateRecord = null;
  let serverConfirmedCertExpiresAt = 0;
  let certUpdateConsecutiveFailures = 0;
  let clusterReconnectAttempt = 0;
  let clusterMissedPongs = 0;
  let clusterSessionGen = 0;
  let clusterConnectAttemptSeq = 0;
  let intentionalDisconnect = false;
  let pendingConnectReject = null;
  let heldNodeLock = null; // null | { clusterId, nodeId, release, settledPromise }
  let pendingLockReleasePromise = null;
  let activeOpenSocketFn = null;
  let pendingResumeWaiters = [];
  let stopSharingInFlight = null;

  let currentVm = null;
  let p2pHost = null;
  let clusterMesh = null;
  let clusterMeshScopeKey = "";
  let codeSyncVmAdapter = null;
  let codeSyncEngine = null;
  let codeSyncScopeKey = "";
  let pendingCodeSyncSnapshot = null;
  let localViewerCount = 0;
  let desiredLocalPgProvider = null; // null | { active: true, dbName }
  const desiredSlotEnvByCluster = new Map(); // clusterId -> { config, localApplied }
  const controllerRebaseEpochByCluster = new Map(); // clusterId -> monotonic rebaseEpoch
  const persistedTagSyncByCluster = new Map(); // `${clusterId}:${nodeId}` -> { tagCodeState, verifiedRebaseCmds }

  function defaultAllowedPortsForRole(role) {
    if (role === "control" || role === "web") return [4000, 5432];
    if (role === "worker") return [5432];
    return [];
  }

  const activeInvites = new Map();
  const pendingApprovals = new Map();

  function log(msg) {
    try {
      onStatusLog?.(msg);
    } catch {}
  }

  function clearPendingCertUpdate() {
    if (certUpdateAckTimer) {
      clearTimeout(certUpdateAckTimer);
      certUpdateAckTimer = null;
    }
    pendingCertUpdateExpiresAt = 0;
    pendingCertUpdatePrevExpiresAt = 0;
    pendingCertUpdateRecord = null;
  }

  function clearClusterTimers({ keepCertRenew = false } = {}) {
    if (clusterPingTimer) {
      clearInterval(clusterPingTimer);
      clusterPingTimer = null;
    }
    if (clusterConnectTimer) {
      clearTimeout(clusterConnectTimer);
      clusterConnectTimer = null;
    }
    if (clusterReconnectTimer) {
      clearTimeout(clusterReconnectTimer);
      clusterReconnectTimer = null;
    }
    clearPendingCertUpdate();
    if (!keepCertRenew && certRenewTimer) {
      clearTimeout(certRenewTimer);
      certRenewTimer = null;
    }
  }

  function flushResumeWaiters({ ok = false, state = null, error = null } = {}) {
    if (pendingResumeWaiters.length === 0) return;
    const waiters = pendingResumeWaiters.splice(0);
    for (const w of waiters) {
      try {
        if (ok) w.resolve(state);
        else w.reject(error instanceof Error ? error : new Error(String(error || "Signaling resume failed")));
      } catch {}
    }
  }

  function releaseActiveNodeLock() {
    const held = heldNodeLock;
    heldNodeLock = null;
    if (typeof held?.release === "function") {
      try { held.release(); } catch {}
    }
    if (held?.settledPromise) {
      const prev = pendingLockReleasePromise;
      pendingLockReleasePromise = prev
        ? Promise.allSettled([prev, held.settledPromise])
        : held.settledPromise.catch(() => {});
    }
  }

  async function acquireSingleNodeLockHandle(clusterId, nodeId) {
    if (!webLocks || typeof webLocks.request !== "function") {
      return { acquired: true, release: null, settledPromise: null };
    }
    const lockName = `phx_cluster_node_${clusterId}_${nodeId}`;
    return await new Promise((resolve) => {
      let settled = false;
      let settledPromise = null;
      try {
        settledPromise = Promise.resolve(
          webLocks.request(lockName, { ifAvailable: true }, (lock) => {
            if (!lock) {
              if (!settled) {
                settled = true;
                resolve({ acquired: false, release: null, settledPromise: null });
              }
              return;
            }
            return new Promise((releaseResolve) => {
              if (!settled) {
                settled = true;
                queueMicrotask(() => {
                  resolve({ acquired: true, release: releaseResolve, settledPromise });
                });
              }
            });
          })
        ).catch(() => {
          if (!settled) {
            settled = true;
            resolve({ acquired: true, release: null, settledPromise: null });
          }
        });
      } catch {
        if (!settled) {
          settled = true;
          resolve({ acquired: true, release: null, settledPromise: null });
        }
      }
    });
  }

  async function acquireFirstAvailableNodeLock(
    clusterId,
    candidateNodeIds,
    { isCancelled = null } = {}
  ) {
    const checkCancelled = () => typeof isCancelled === "function" && Boolean(isCancelled());
    if (checkCancelled()) {
      return { acquired: false, nodeId: null, cancelled: true };
    }
    if (pendingLockReleasePromise) {
      const toWait = pendingLockReleasePromise;
      await toWait.catch(() => {});
      if (pendingLockReleasePromise === toWait) {
        pendingLockReleasePromise = null;
      }
      if (checkCancelled()) {
        return { acquired: false, nodeId: null, cancelled: true };
      }
    }
    const candidates = [];
    const seen = new Set();
    for (const rawId of candidateNodeIds || []) {
      if (typeof rawId === "string" && NODE_ID_RE.test(rawId) && !seen.has(rawId)) {
        seen.add(rawId);
        candidates.push(rawId);
      }
    }
    for (const nid of candidates) {
      if (checkCancelled()) {
        return { acquired: false, nodeId: null, cancelled: true };
      }
      if (heldNodeLock && heldNodeLock.clusterId === clusterId && heldNodeLock.nodeId === nid) {
        return { acquired: true, nodeId: nid };
      }
      const res = await acquireSingleNodeLockHandle(clusterId, nid);
      if (checkCancelled()) {
        if (res.acquired && typeof res.release === "function") {
          try { res.release(); } catch {}
        }
        return { acquired: false, nodeId: null, cancelled: true };
      }
      if (res.acquired) {
        const prev = heldNodeLock;
        heldNodeLock = {
          clusterId,
          nodeId: nid,
          release: res.release,
          settledPromise: res.settledPromise,
        };
        if (prev && typeof prev.release === "function") {
          try { prev.release(); } catch {}
        }
        return { acquired: true, nodeId: nid };
      }
    }
    return { acquired: false, nodeId: null };
  }

  function summarizeCluster(rec) {
    if (!rec) return null;
    const certPayload = rec.nodeCert?.payload || null;
    const role = certPayload?.role || (rec.isController ? "control" : "web");
    let shareUrl = null;
    if (canRoleServeWeb(role) && rec.viewerKey) {
      try {
        shareUrl = formatClusterShareUrl(rec.clusterId, rec.viewerKey);
      } catch {}
    }
    return {
      clusterId: rec.clusterId,
      name: rec.name,
      isController: Boolean(rec.isController && rec.rootKeypair),
      isEphemeral: Boolean(
        typeof vault.isEphemeralCluster === "function" && vault.isEphemeralCluster(rec.clusterId)
      ),
      boundProjectSlug: rec.boundProjectSlug || null,
      approvalMode:
        rec.approvalMode === "approval" || rec.approvalMode === "open"
          ? rec.approvalMode
          : null,
      rootPubHash: rec.rootKeypair?.rootPubHash || null,
      viewerKey: rec.viewerKey || null,
      viewerKeyEpoch: rec.viewerKeyEpoch || rec.viewerKeyPolicy?.payload?.keyEpoch || (rec.viewerKey ? 1 : 0),
      shareUrl,
      nodeId: rec.nodeIdentity?.nodeId || null,
      role,
      variant: certPayload?.variant || "blue",
      label: certPayload?.label || "node",
      certExpiresAt: certPayload?.expiresAt || null,
      routingPolicy: rec.routingPolicy || null,
      revocationEpoch: rec.revocationList?.payload?.epoch || 0,
      revokedNodeIds: Array.isArray(rec.revocationList?.payload?.revokedNodeIds)
        ? [...rec.revocationList.payload.revokedNodeIds]
        : [],
      knownNodes: rec.knownNodes ? { ...rec.knownNodes } : {},
      createdAt: rec.createdAt,
      updatedAt: rec.updatedAt,
    };
  }

  function getActiveRecordCached() {
    if (!activeClusterId) return null;
    return cachedClusters.find((c) => c.clusterId === activeClusterId) || null;
  }

  function getFirstActiveInviteSummary() {
    for (const inv of activeInvites.values()) {
      if (
        inv.status === "open" ||
        inv.status === "handshaking" ||
        inv.status === "awaiting_approval" ||
        inv.status === "approving"
      ) {
        return {
          enrollId: inv.enrollId,
          clusterId: inv.clusterId,
          role: inv.role,
          variant: inv.variant,
          label: inv.label,
          joinUrl: inv.joinUrl,
          expiresAt: inv.expiresAt,
          status: inv.status,
        };
      }
    }
    return null;
  }

  function getPendingApprovalsList() {
    const out = [];
    for (const p of pendingApprovals.values()) {
      out.push({
        enrollId: p.enrollId,
        clusterId: p.clusterId,
        sasCode: p.sasCode,
        nodeId: p.nodeId,
        nodePubKeyB64: p.nodePubKeyB64,
        requestedRole: p.requestedRole,
        requestedVariant: p.requestedVariant,
        requestedLabel: p.requestedLabel,
        expiresAt: p.expiresAt,
        receivedAt: p.receivedAt,
      });
    }
    return out;
  }

  function getState() {
    const activeRec = getActiveRecordCached();
    const activeSummary = summarizeCluster(activeRec);
    const meshStatus = clusterMesh ? clusterMesh.getStatus() : null;
    const activeDesiredSlotEnv =
      activeClusterId ? desiredSlotEnvByCluster.get(activeClusterId)?.config || null : null;
    const activeMeshSlotEnv =
      meshStatus && meshStatus.clusterId === activeClusterId ? meshStatus.slotEnvConfig : null;
    const vaultStatus =
      typeof vault.getVaultStatus === "function"
        ? vault.getVaultStatus()
        : {
            mode: "ram",
            locked: false,
            needsUnlock: false,
            vaultChangedInAnotherTab: false,
            hasEncryptedVault: false,
            vaultProbeState: "unknown",
          };
    const isEphemeral = Boolean(
      activeClusterId &&
        typeof vault.isEphemeralCluster === "function" &&
        vault.isEphemeralCluster(activeClusterId)
    );
    const isPinnedPermanent = Boolean(
      activeRec && !isEphemeral && vaultStatus.mode === "encrypted_idb" && !vaultStatus.locked
    );
    const signalingOffline = Boolean(connectionState === "error" && localViewerCount > 0);
    const shareState =
      (connectionState === "connected" && serveWebFlag) || localViewerCount > 0
        ? "live"
        : connectionState === "connecting"
          ? "starting"
          : connectionState === "error" && localViewerCount === 0
            ? "error"
            : "off";
    const liveViewerSum = liveNodes.reduce((acc, n) => acc + (Number(n?.viewerCount) || 0), 0);
    const clusterViewerCount = Math.max(liveViewerSum, localViewerCount);
    return {
      clusters: cachedClusters.map(summarizeCluster),
      activeClusterId,
      activeCluster: activeSummary,
      connectionState,
      shareState,
      signalingOffline,
      isEphemeral,
      isPinnedPermanent,
      lastError,
      serveWeb: serveWebFlag,
      draining: localDraining,
      approvalMode: currentApprovalMode,
      activePeers: activePeers.map((p) => ({ ...p })),
      pendingPeers: pendingPeers.map((p) => ({ ...p })),
      localViewerCount,
      clusterViewerCount,
      nodes: liveNodes.map((n) => ({ ...n })),
      routingPolicy: activeRec?.routingPolicy || null,
      revocationEpoch: activeSummary?.revocationEpoch || 0,
      revokedNodeIds: activeSummary?.revokedNodeIds || [],
      activeInvite: getFirstActiveInviteSummary(),
      pendingEnrollments: getPendingApprovalsList(),
      mesh: meshStatus,
      slotEnvConfig: activeMeshSlotEnv || activeDesiredSlotEnv || null,
      appliedEnvEpoch: meshStatus?.appliedEnvEpoch ?? 0,
      localStale: Boolean(meshStatus?.localStale),
      tagCodeState: pendingCodeSyncSnapshot
        ? pendingCodeSyncSnapshot.tagCodeState
        : codeSyncEngine
          ? codeSyncEngine.getTagCodeState()
          : {},
      tagReleaseStatus: pendingCodeSyncSnapshot
        ? pendingCodeSyncSnapshot.tagReleaseStatus
        : codeSyncEngine
          ? codeSyncEngine.getTagReleaseStatus()
          : {},
      vaultStatus,
    };
  }

  function emitState(codeSyncSnap = null) {
    pendingCodeSyncSnapshot = codeSyncSnap || null;
    try {
      onStateChange?.(getState());
    } catch {} finally {
      pendingCodeSyncSnapshot = null;
    }
  }

  async function refreshCacheFromStore() {
    cachedClusters = await vault.listClusters();
    const isEphem = (cid) =>
      Boolean(cid && typeof vault.isEphemeralCluster === "function" && vault.isEphemeralCluster(cid));
    const storedActive = await vault.getActiveClusterId();
    if (
      activeClusterId &&
      isEphem(activeClusterId) &&
      cachedClusters.some((c) => c.clusterId === activeClusterId)
    ) {
      // Preserve active ephemeral cluster in memory without persisting activeClusterId to IDB
    } else if (storedActive && cachedClusters.some((c) => c.clusterId === storedActive)) {
      activeClusterId = storedActive;
    } else if (cachedClusters.length > 0) {
      const firstPermanent = cachedClusters.find((c) => !isEphem(c.clusterId));
      activeClusterId = (firstPermanent || cachedClusters[0]).clusterId;
      if (!isEphem(activeClusterId)) {
        await vault.setActiveClusterId(activeClusterId);
      }
    } else {
      activeClusterId = null;
    }
    if (connectionState === "offline") {
      const curRec = getActiveRecordCached();
      activeNodeId = curRec?.nodeIdentity?.nodeId || null;
    }
    emitState();
    return getState();
  }

  async function init() {
    if (typeof vault.hasEncryptedVault === "function") {
      await vault.hasEncryptedVault().catch(() => false);
    }
    return await refreshCacheFromStore();
  }

  function destroyCodeSyncEngine() {
    if (codeSyncEngine) {
      try {
        codeSyncEngine.destroy();
      } catch {}
      codeSyncEngine = null;
      codeSyncScopeKey = "";
    }
  }

  function ensureCodeSyncEngine(rec, meshInst) {
    if (!rec || !meshInst) return null;
    const cid = rec.clusterId || "";
    const nid = rec.nodeIdentity?.nodeId || "";
    const role = rec.nodeCert?.payload?.role || (rec.isController ? "control" : "web");
    if (!cid || !nid || !CODE_SYNC_ROLES.has(role)) {
      destroyCodeSyncEngine();
      return null;
    }
    const isCtrl = Boolean(role === "control" && rec.isController && rec.rootKeypair?.rootSecretKeyB64);
    const scopeKey = `${cid}|${nid}|${role}|${isCtrl ? "ctrl" : "member"}`;
    if (codeSyncEngine && codeSyncScopeKey === scopeKey) {
      return codeSyncEngine;
    }
    destroyCodeSyncEngine();

    const expectedRootPubHash = resolveRecordRootPubHash(rec);
    const selfVariant = rec.nodeCert?.payload?.variant || "blue";
    const localTag = getEffectiveNodeVariant(
      { nodeId: nid, variant: selfVariant },
      rec.routingPolicy || null
    );
    const persistedEpoch = Math.max(
      controllerRebaseEpochByCluster.get(cid) || 0,
      Number.isSafeInteger(rec.controllerRebaseEpoch) && rec.controllerRebaseEpoch >= 0
        ? rec.controllerRebaseEpoch
        : 0
    );
    controllerRebaseEpochByCluster.set(cid, persistedEpoch);

    const persistKey = `${cid}:${nid}`;
    const memPersisted = persistedTagSyncByCluster.get(persistKey) || null;
    const initialTagCodeState = {
      ...(rec.persistedTagCodeState && typeof rec.persistedTagCodeState === "object"
        ? rec.persistedTagCodeState
        : {}),
      ...(memPersisted?.tagCodeState || {}),
    };
    const mergedRawRebaseCmds = {
      ...(rec.verifiedRebaseCmds && typeof rec.verifiedRebaseCmds === "object"
        ? rec.verifiedRebaseCmds
        : {}),
      ...(memPersisted?.verifiedRebaseCmds || {}),
    };
    const initialVerifiedRebaseCmds = {};
    for (const [t, item] of Object.entries(mergedRawRebaseCmds)) {
      if (!item || !item.payload || typeof item.sigB64 !== "string") continue;
      try {
        initialVerifiedRebaseCmds[t] = {
          payload: item.payload,
          sigBytes: base64UrlToBytes(item.sigB64),
        };
      } catch {}
    }

    let signRebaseFn = null;
    if (isCtrl && rec.rootKeypair?.rootSecretKeyB64 && rec.rootKeypair?.rootPubKeyB64) {
      const rootSecB64 = rec.rootKeypair.rootSecretKeyB64;
      const rootPubB64 = rec.rootKeypair.rootPubKeyB64;
      signRebaseFn = (fields) =>
        signTagRebaseCmd(base64UrlToBytes(rootSecB64), base64UrlToBytes(rootPubB64), fields);
    }

    const engine = createCodeSyncEngine({
      clusterId: cid,
      selfNodeId: nid,
      selfRole: role,
      selfVariant,
      isController: isCtrl,
      localTag: isValidTag(localTag) ? localTag : "blue",
      routingPolicy: rec.routingPolicy || null,
      expectedRootPubHash,
      initialRebaseEpoch: persistedEpoch,
      initialTagCodeState,
      initialVerifiedRebaseCmds,
      vm: codeSyncVmAdapter,
      transport: {
        sendFrame: (peerId, msgType, streamId, payload, opts) =>
          meshInst.sendTagCodeFrame?.(peerId, msgType, streamId, payload, opts) ?? Promise.resolve(false),
        broadcastFrame: (msgType, payload, opts) =>
          meshInst.broadcastTagCodeFrame?.(msgType, payload, opts) ?? Promise.resolve([]),
        getPeers: () => meshInst.getCodeSyncPeers?.() || [],
      },
      signRebaseCmd: signRebaseFn,
      verifyRebaseCmd: (payload, sigBytes, opts) => verifyTagRebaseCmd(payload, sigBytes, opts),
      onRebaseEpochAdvance: (nextEpoch) => {
        const curMax = controllerRebaseEpochByCluster.get(cid) || 0;
        const merged = Math.max(curMax, nextEpoch);
        controllerRebaseEpochByCluster.set(cid, merged);
        void vault
          .updateCluster(
            cid,
            (cur) => ({
              ...cur,
              controllerRebaseEpoch: Math.max(cur.controllerRebaseEpoch || 0, merged),
            }),
            { nodeId: nid, pinTab: false }
          )
          .catch(() => {});
      },
      onPersistTagCodeState: (persisted) => {
        if (!persisted || typeof persisted !== "object") return;
        const nextTagStates =
          persisted.tagCodeState && typeof persisted.tagCodeState === "object"
            ? persisted.tagCodeState
            : {};
        const nextEncodedCmds = {};
        if (persisted.verifiedRebaseCmds && typeof persisted.verifiedRebaseCmds === "object") {
          for (const [t, item] of Object.entries(persisted.verifiedRebaseCmds)) {
            if (!item || !item.payload || !(item.sigBytes instanceof Uint8Array)) continue;
            nextEncodedCmds[t] = {
              payload: item.payload,
              sigB64: bytesToBase64Url(item.sigBytes),
            };
          }
        }
        const prevMem = persistedTagSyncByCluster.get(persistKey) || {
          tagCodeState: {},
          verifiedRebaseCmds: {},
        };
        const mergedMem = {
          tagCodeState: { ...prevMem.tagCodeState, ...nextTagStates },
          verifiedRebaseCmds: { ...prevMem.verifiedRebaseCmds, ...nextEncodedCmds },
        };
        persistedTagSyncByCluster.set(persistKey, mergedMem);
        void vault
          .updateCluster(
            cid,
            (cur) => ({
              ...cur,
              persistedTagCodeState: {
                ...(cur.persistedTagCodeState || {}),
                ...nextTagStates,
              },
              verifiedRebaseCmds: {
                ...(cur.verifiedRebaseCmds || {}),
                ...nextEncodedCmds,
              },
            }),
            { nodeId: nid, pinTab: false }
          )
          .catch(() => {});
      },
      onStateChange: (snap) => emitState(snap),
      onLog: (line) => log(line),
    });

    meshInst.setTagCodeFrameHandler?.((ev) => {
      void engine.handleIncomingFrame(ev);
    });
    meshInst.setCodeSyncPeerHandlers?.({
      onPeerPqcReady: (peerInfo) => engine.handlePeerConnected(peerInfo),
      onPeerDisconnected: (peerId) => engine.handlePeerDisconnected(peerId),
    });

    codeSyncEngine = engine;
    codeSyncScopeKey = scopeKey;
    return engine;
  }

  function ensureClusterMeshInstance(rec = null) {
    if (typeof createClusterMesh !== "function") return null;
    const cid = rec?.clusterId || activeClusterId || "";
    const role = rec?.nodeCert?.payload?.role || (rec?.isController ? "control" : "web");
    const hasRootSecret = Boolean(
      role === "control" && rec?.isController && rec?.rootKeypair?.rootSecretKeyB64
    );
    const scopeKey = `${cid}|${role}|${hasRootSecret ? "ctrl" : "member"}`;
    if (clusterMesh && clusterMeshScopeKey === scopeKey) {
      if (rec) ensureCodeSyncEngine(rec, clusterMesh);
      return clusterMesh;
    }
    if (clusterMesh) {
      destroyCodeSyncEngine();
      try {
        clusterMesh.stop();
      } catch {}
      clusterMesh = null;
      clusterMeshScopeKey = "";
    }
    let epochAuth = null;
    if (hasRootSecret && CLUSTER_ID_RE.test(cid)) {
      try {
        epochAuth = createSlotEnvEpochAuth({
          clusterId: cid,
          rootSecretKeyB64: rec.rootKeypair.rootSecretKeyB64,
        });
      } catch (err) {
        log(`[cluster-mesh] Failed deriving slot env epoch MAC (${err?.message || err})`);
      }
    }
    clusterMeshScopeKey = scopeKey;
    clusterMesh = createClusterMesh({
      getVm: () => currentVm,
      RTCPeerConnectionImpl: PcCtor,
      deferBeamBootstrap: Boolean(deferBeamBootstrap),
      sendNodeSignal: (targetNodeId, payload) =>
        sendClusterWs({ type: "signal", target: targetNodeId, payload }),
      ...(epochAuth
        ? {
            signSlotEnvEpoch: epochAuth.signSlotEnvEpoch,
            verifySlotEnvEpoch: epochAuth.verifySlotEnvEpoch,
          }
        : {}),
      onMeshStateChange: (meshStatus) => {
        if (meshStatus?.active && meshStatus.clusterId && meshStatus.slotEnvConfig) {
          const rec = cachedClusters.find((c) => c.clusterId === meshStatus.clusterId);
          if (
            rec?.isController &&
            (meshStatus.slotEnvConfig.epoch > 0 || desiredSlotEnvByCluster.has(meshStatus.clusterId))
          ) {
            desiredSlotEnvByCluster.set(meshStatus.clusterId, {
              config: meshStatus.slotEnvConfig,
              localApplied: {
                slot: meshStatus.localSlot || "blue",
                epoch: meshStatus.appliedEnvEpoch || 0,
                pgProviderNodeId: meshStatus.appliedPgProviderNodeId || "",
                env: { ...(meshStatus.appliedEnv || {}) },
              },
            });
          }
        }
        emitState();
      },
      onClusterPgChange: (pgInfo) => {
        try {
          onClusterPgChange?.(pgInfo);
        } catch {}
      },
      onSlotEnvChange: (slotEnv) => {
        try {
          onSlotEnvChange?.(slotEnv);
        } catch {}
      },
      onStatusLog: (line) => log(line),
    });
    if (rec) {
      ensureCodeSyncEngine(rec, clusterMesh);
    }
    return clusterMesh;
  }

  function resolveRecordRootPubHash(rec) {
    if (!rec) return "";
    if (rec.rootKeypair?.rootPubHash) return rec.rootKeypair.rootPubHash;
    if (rec.rootPubHash) return rec.rootPubHash;
    const rootPubB64 = rec.nodeCert?.payload?.rootPubKeyB64 || rec.nodeCert?.rootPubKeyB64;
    if (rootPubB64) {
      try {
        return sha512Hex(base64UrlToBytes(rootPubB64));
      } catch {}
    }
    return "";
  }

  function setVm(nextVm) {
    const changed = currentVm !== nextVm;
    currentVm = nextVm;
    if (p2pHost && typeof p2pHost.setVm === "function") {
      p2pHost.setVm(nextVm);
    }
    if (changed && nextVm && clusterMesh && connectionState === "connected") {
      void clusterMesh.rebootstrapGuestBeam?.();
    }
    if (changed && nextVm && codeSyncEngine) {
      void codeSyncEngine.notifyVmReady?.();
    }
  }

  function notifyCodeSyncVmReady() {
    if (codeSyncEngine) {
      void codeSyncEngine.notifyVmReady?.();
    }
  }

  function notifyGuestBeamRestarted() {
    if (clusterMesh && connectionState === "connected") {
      void clusterMesh.rebootstrapGuestBeam?.();
    }
  }

  function setLocalPgProvider(info) {
    desiredLocalPgProvider = info && info.active ? { active: true, dbName: info.dbName } : null;
    if (clusterMesh && connectionState === "connected") {
      try {
        return clusterMesh.setLocalPgProvider?.(desiredLocalPgProvider) ?? false;
      } catch (err) {
        log(`[cluster-mesh] Failed updating local PG provider (${err?.message || err})`);
        return false;
      }
    }
    return false;
  }

  function setCodeSyncVmAdapter(adapter) {
    codeSyncVmAdapter = adapter || null;
    codeSyncEngine?.setVmAdapter?.(codeSyncVmAdapter);
  }

  async function syncTagFrom(targetTag, sourceTag) {
    if (!codeSyncEngine) {
      throw new Error("Code sync engine is not active");
    }
    return await codeSyncEngine.syncTagFrom(targetTag, sourceTag);
  }

  function notifyLocalCodeChange(relPaths = []) {
    codeSyncEngine?.noteLocalChange?.(relPaths);
  }

  async function flushLocalCodeSync(opts = {}) {
    if (!codeSyncEngine) return null;
    return await codeSyncEngine.flushLocal(opts);
  }

  function getTagCodeState() {
    return codeSyncEngine ? codeSyncEngine.getTagCodeState() : {};
  }

  function getTagReleaseStatus() {
    return codeSyncEngine ? codeSyncEngine.getTagReleaseStatus() : {};
  }

  function retryTagCodeSync() {
    codeSyncEngine?.retrySync?.();
  }

  function syncLocalSlotToMesh(rec, policy) {
    if (!clusterMesh || !rec?.nodeCert?.payload) return;
    const resolvedPolicy = policy || rec.routingPolicy || null;
    const eff = getEffectiveNodeVariant(
      { nodeId: rec.nodeIdentity?.nodeId, variant: rec.nodeCert.payload.variant || "blue" },
      resolvedPolicy
    );
    clusterMesh.setLocalEffectiveSlot?.(eff);
    codeSyncEngine?.handleRoutingPolicyUpdate?.(resolvedPolicy);
  }

  function buildSlotEnvBase(cid = activeClusterId) {
    const meshStatus = clusterMesh?.getStatus?.();
    const meshSlotCfg =
      meshStatus && meshStatus.clusterId === cid ? meshStatus.slotEnvConfig : null;
    const savedEntry = cid ? desiredSlotEnvByCluster.get(cid) : null;
    const base = meshSlotCfg || savedEntry?.config || {
      epoch: 0,
      slots: {
        blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
        green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
        canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
      },
    };
    const cloneSlot = (s) => ({
      pgProviderNodeId: typeof s?.pgProviderNodeId === "string" ? s.pgProviderNodeId : "",
      env: s?.env && typeof s.env === "object" ? { ...s.env } : {},
      stagedEpoch: Number.isSafeInteger(s?.stagedEpoch) && s.stagedEpoch >= 0 ? s.stagedEpoch : 0,
      applyEpoch: Number.isSafeInteger(s?.applyEpoch) && s.applyEpoch >= 0 ? s.applyEpoch : 0,
    });
    return {
      epoch: Number.isSafeInteger(base.epoch) && base.epoch >= 0 ? base.epoch : 0,
      slots: {
        blue: cloneSlot(base.slots?.blue),
        green: cloneSlot(base.slots?.green),
        canary: cloneSlot(base.slots?.canary),
      },
    };
  }

  function snapshotMeshLocalApplied(meshStatus, fallback = null) {
    if (!meshStatus || typeof meshStatus !== "object") return fallback;
    return {
      slot: meshStatus.localSlot || "blue",
      epoch: Number.isSafeInteger(meshStatus.appliedEnvEpoch) ? meshStatus.appliedEnvEpoch : 0,
      pgProviderNodeId:
        typeof meshStatus.appliedPgProviderNodeId === "string"
          ? meshStatus.appliedPgProviderNodeId
          : "",
      env:
        meshStatus.appliedEnv && typeof meshStatus.appliedEnv === "object"
          ? { ...meshStatus.appliedEnv }
          : {},
    };
  }

  function stageSlotEnv(slot, { pgProviderNodeId = "", env = {} } = {}) {
    const activeRec = getActiveRecordCached();
    if (!activeRec || !activeRec.isController) {
      throw new Error("Only the control node can stage slot environment settings");
    }
    const cid = activeRec.clusterId;
    const cleanSlot = ["blue", "green", "canary"].includes(slot) ? slot : "green";
    const cleanProv = typeof pgProviderNodeId === "string" ? pgProviderNodeId.trim() : "";
    const cleanEnv = env && typeof env === "object" && !Array.isArray(env) ? { ...env } : {};
    const prevSaved = desiredSlotEnvByCluster.get(cid) || null;

    if (
      clusterMesh &&
      connectionState === "connected" &&
      clusterMesh.isActiveFor?.(cid, activeRec.nodeIdentity?.nodeId) &&
      typeof clusterMesh.stageSlotEnv === "function"
    ) {
      clusterMesh.stageSlotEnv(cleanSlot, { pgProviderNodeId: cleanProv, env: cleanEnv });
      const st = clusterMesh.getStatus?.();
      const updatedCfg = st?.slotEnvConfig || prevSaved?.config || null;
      if (updatedCfg) {
        desiredSlotEnvByCluster.set(cid, {
          config: updatedCfg,
          localApplied: snapshotMeshLocalApplied(st, prevSaved?.localApplied || null),
        });
      }
      emitState();
      return updatedCfg;
    }

    const nextConfig = buildSlotEnvBase(cid);
    nextConfig.epoch += 1;
    const prevSlot = nextConfig.slots[cleanSlot];
    nextConfig.slots[cleanSlot] = {
      pgProviderNodeId: cleanProv,
      env: cleanEnv,
      stagedEpoch: nextConfig.epoch,
      applyEpoch: prevSlot.applyEpoch || 0,
    };
    desiredSlotEnvByCluster.set(cid, {
      config: nextConfig,
      localApplied: prevSaved?.localApplied || null,
    });
    if (
      clusterMesh &&
      connectionState === "connected" &&
      clusterMesh.isActiveFor?.(cid, activeRec.nodeIdentity?.nodeId)
    ) {
      clusterMesh.setSlotEnvConfig?.({ ...nextConfig, mode: "stage" });
      const st = clusterMesh.getStatus?.();
      if (st?.slotEnvConfig) {
        desiredSlotEnvByCluster.set(cid, {
          config: st.slotEnvConfig,
          localApplied: snapshotMeshLocalApplied(st, prevSaved?.localApplied || null),
        });
      }
    }
    emitState();
    return desiredSlotEnvByCluster.get(cid)?.config || nextConfig;
  }

  function applySlotEnv(slot) {
    const activeRec = getActiveRecordCached();
    if (!activeRec || !activeRec.isController) {
      throw new Error("Only the control node can apply slot environment settings");
    }
    const cid = activeRec.clusterId;
    const cleanSlot = ["blue", "green", "canary"].includes(slot) ? slot : "green";
    const prevSaved = desiredSlotEnvByCluster.get(cid) || null;

    if (
      clusterMesh &&
      connectionState === "connected" &&
      clusterMesh.isActiveFor?.(cid, activeRec.nodeIdentity?.nodeId) &&
      typeof clusterMesh.applySlotEnv === "function"
    ) {
      clusterMesh.applySlotEnv(cleanSlot);
      const st = clusterMesh.getStatus?.();
      const updatedCfg = st?.slotEnvConfig || prevSaved?.config || null;
      if (updatedCfg) {
        desiredSlotEnvByCluster.set(cid, {
          config: updatedCfg,
          localApplied: snapshotMeshLocalApplied(st, prevSaved?.localApplied || null),
        });
      }
      emitState();
      return updatedCfg;
    }

    const nextConfig = buildSlotEnvBase(cid);
    nextConfig.epoch += 1;
    const prevSlot = nextConfig.slots[cleanSlot];
    const appliedEp = Math.max(prevSlot.stagedEpoch || 0, nextConfig.epoch);
    nextConfig.slots[cleanSlot] = {
      ...prevSlot,
      stagedEpoch: appliedEp,
      applyEpoch: appliedEp,
    };
    desiredSlotEnvByCluster.set(cid, {
      config: nextConfig,
      localApplied: prevSaved?.localApplied || null,
    });
    if (
      clusterMesh &&
      connectionState === "connected" &&
      clusterMesh.isActiveFor?.(cid, activeRec.nodeIdentity?.nodeId)
    ) {
      clusterMesh.setSlotEnvConfig?.({ ...nextConfig, mode: "apply" });
      const st = clusterMesh.getStatus?.();
      if (st?.slotEnvConfig) {
        desiredSlotEnvByCluster.set(cid, {
          config: st.slotEnvConfig,
          localApplied: snapshotMeshLocalApplied(st, prevSaved?.localApplied || null),
        });
      }
    }
    emitState();
    return desiredSlotEnvByCluster.get(cid)?.config || nextConfig;
  }

  function updateSlotEnv(slot, { pgProviderNodeId = "", env = {}, apply = false } = {}) {
    const res = stageSlotEnv(slot, { pgProviderNodeId, env });
    if (apply) {
      return applySlotEnv(slot);
    }
    return res;
  }

  function sendClusterWs(obj) {
    if (!clusterWs || clusterWs.readyState !== 1) return false;
    try {
      clusterWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function getClusterShareUrl(clusterId = activeClusterId, { variant = null, useSubdomain: subOpt } = {}) {
    const rec = cachedClusters.find((c) => c.clusterId === clusterId);
    if (!rec) {
      throw new Error("Cluster not found");
    }
    if (!rec.viewerKey) {
      throw new Error("This node does not hold a viewer share key");
    }
    return formatClusterShareUrl(rec.clusterId, rec.viewerKey, {
      useSubdomain: subOpt,
      variant: variant || null,
    });
  }

  async function selectCluster(clusterId) {
    const rec = await vault.getCluster(clusterId);
    if (!rec) {
      throw new Error("Cluster not found in vault");
    }
    if (activeClusterId && activeClusterId !== clusterId && connectionState !== "offline") {
      disconnectCluster();
    }
    liveNodes = [];
    localDraining = false;
    activeClusterId = clusterId;
    activeNodeId = rec.nodeIdentity?.nodeId || null;
    if (!isEphemeralCluster(clusterId)) {
      await vault.setActiveClusterId(clusterId);
    }
    await refreshCacheFromStore();
    return summarizeCluster(rec);
  }

  // --------------------------------------------------------------------------
  // Vault Encryption Controls (RAM-only default + Opt-in Encrypted IDB)
  // --------------------------------------------------------------------------

  async function unlockEncryptedVault(passphrase, opts = {}) {
    if (typeof vault.unlockEncryptedVault !== "function") {
      throw new Error("Encrypted vault persistence is not supported by this store");
    }
    const status = await vault.unlockEncryptedVault(passphrase, opts);
    await refreshCacheFromStore();
    log("[cluster] Unlocked encrypted IndexedDB cluster vault");
    return status;
  }

  async function resetEncryptedVault(newPassphrase, opts = {}) {
    if (typeof vault.resetEncryptedVault !== "function") {
      throw new Error("Encrypted vault reset is not supported by this store");
    }
    const activeIsEphem = Boolean(
      activeClusterId &&
        typeof vault.isEphemeralCluster === "function" &&
        vault.isEphemeralCluster(activeClusterId)
    );
    if (!activeIsEphem && connectionState !== "offline") {
      disconnectCluster();
    }
    const status = await vault.resetEncryptedVault(newPassphrase, opts);
    await refreshCacheFromStore();
    log("[cluster] Replaced encrypted IndexedDB cluster vault");
    return status;
  }

  async function lockEncryptedVault() {
    disconnectCluster();
    destroyCodeSyncEngine();
    clusterMesh = null;
    clusterMeshScopeKey = "";
    desiredSlotEnvByCluster.clear();
    controllerRebaseEpochByCluster.clear();
    persistedTagSyncByCluster.clear();
    for (const eid of Array.from(activeInvites.keys())) {
      cancelEnrollmentInvite(eid);
    }
    let status = null;
    if (typeof vault.lockEncryptedVault === "function") {
      status = await vault.lockEncryptedVault();
    }
    await refreshCacheFromStore();
    log("[cluster] Locked cluster vault and cleared in-memory keys");
    return status;
  }

  async function hasEncryptedVault() {
    if (typeof vault.hasEncryptedVault !== "function") return false;
    const res = await vault.hasEncryptedVault();
    emitState();
    return res;
  }

  function getVaultStatus() {
    return typeof vault.getVaultStatus === "function"
      ? vault.getVaultStatus()
      : {
          mode: "ram",
          locked: false,
          needsUnlock: false,
          vaultChangedInAnotherTab: false,
          hasEncryptedVault: false,
          vaultProbeState: "unknown",
        };
  }

  function isEphemeralCluster(clusterId = activeClusterId) {
    return Boolean(
      clusterId &&
        typeof vault.isEphemeralCluster === "function" &&
        vault.isEphemeralCluster(clusterId)
    );
  }

  // --------------------------------------------------------------------------
  // Cluster Creation, Backup, Restore & Deletion
  // --------------------------------------------------------------------------

  async function createCluster({
    name = "My Cluster",
    variant = "blue",
    label = "node-1",
    ephemeral = false,
    boundProjectSlug = null,
  } = {}) {
    const resolvedVariant = VALID_VARIANTS.includes(variant) ? variant : "blue";
    const resolvedLabel = validateLabelOrFallback(label, "node-1");
    const now = currentTimeMs();

    const root = generateClusterRoot(now);
    const rootPubBytes = base64UrlToBytes(root.rootPubKeyB64);
    const rootSecBytes = base64UrlToBytes(root.rootSecretKeyB64);

    const nodeIdentity = generateNodeIdentity(now);
    const nodePubBytes = base64UrlToBytes(nodeIdentity.nodePubKeyB64);

    // Backdate notBefore by 5 min to tolerate clock skew across devices
    const nodeCert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId,
      nodePubKeyBytes: nodePubBytes,
      label: resolvedLabel,
      role: "control",
      variant: resolvedVariant,
      meshIp: "10.42.0.1",
      allowedPorts: defaultAllowedPortsForRole("control"),
      issuedAt: now,
      notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
      expiresAt: now + resolvedControlCertTtlMs,
      revocationEpoch: 1,
    });

    const initialBgVariant = resolvedVariant === "green" ? "green" : "blue";
    const routingPolicy = signRoutingPolicy(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId,
      policyEpoch: 1,
      mode: "blue-green",
      activeVariant: initialBgVariant,
      weights: initialBgVariant === "green" ? { blue: 0, green: 100 } : { blue: 100, green: 0 },
      sticky: true,
      pinnedNodeId: null,
      updatedAt: now,
    });

    const revocationList = signRevocationList(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId,
      epoch: 1,
      revokedNodeIds: [],
      updatedAt: now,
    });

    const viewerKnockHash = computeClusterViewerKnockHash(root.clusterId, root.viewerKey);
    const viewerKeyPolicy = signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
      clusterId: root.clusterId,
      keyEpoch: 1,
      viewerKnockHash,
      updatedAt: now,
    });

    const record = {
      clusterId: root.clusterId,
      name: validateLabelOrFallback(name, `Cluster ${root.clusterId.slice(0, 8)}`),
      isController: true,
      rootKeypair: {
        rootPubKeyB64: root.rootPubKeyB64,
        rootSecretKeyB64: root.rootSecretKeyB64,
        rootPubHash: root.rootPubHash,
      },
      boundProjectSlug: ephemeral ? null : boundProjectSlug || null,
      approvalMode: currentApprovalMode,
      viewerKey: root.viewerKey,
      viewerKeyEpoch: 1,
      viewerKeyPolicy,
      nodeIdentity: {
        nodeId: nodeIdentity.nodeId,
        nodePubKeyB64: nodeIdentity.nodePubKeyB64,
        nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
      },
      nodeCert,
      routingPolicy,
      revocationList,
      knownNodes: {
        [nodeIdentity.nodeId]: {
          nodeId: nodeIdentity.nodeId,
          label: resolvedLabel,
          role: "control",
          variant: resolvedVariant,
          expiresAt: nodeCert.payload.expiresAt,
        },
      },
      createdAt: now,
      updatedAt: now,
    };

    const isEphem = Boolean(ephemeral);
    const saved = await vault.saveCluster(record, { pinTab: false, ephemeral: isEphem });
    if (!isEphem) {
      await vault.setActiveClusterId(saved.clusterId);
    }
    activeClusterId = saved.clusterId;
    activeNodeId = saved.nodeIdentity.nodeId;
    await refreshCacheFromStore();
    log(`[cluster] Created cluster ${saved.name} (${saved.clusterId})`);
    return saved;
  }

  async function promoteClusterToPermanent(clusterId = activeClusterId, nameOrOpts = {}, maybeOpts = {}) {
    if (typeof vault.promoteClusterToPermanent !== "function") {
      throw new Error("Promoting temporary clusters is not supported by this store");
    }
    if (!clusterId) {
      throw new Error("Select or create a cluster first");
    }
    const promoted = await vault.promoteClusterToPermanent(clusterId, nameOrOpts, maybeOpts);
    activeClusterId = promoted.clusterId;
    if (
      activeClusterId === promoted.clusterId &&
      connectionState === "connected" &&
      clusterWs &&
      clusterWs.readyState === 1
    ) {
      sendClusterWs({
        type: "cluster-node-state",
        draining: localDraining,
        serveWeb: serveWebFlag,
        viewerKeyEpoch: promoted.viewerKeyEpoch || 0,
        ephemeral: false,
      });
    }
    await refreshCacheFromStore();
    log(`[cluster] Saved cluster ${promoted.name} (${promoted.clusterId}) to permanent vault`);
    return promoted;
  }

  async function deleteCluster(clusterId = activeClusterId) {
    if (!clusterId) return false;
    if (activeClusterId === clusterId && connectionState !== "offline") {
      disconnectCluster();
    }
    for (const [eid, inv] of Array.from(activeInvites.entries())) {
      if (inv.clusterId === clusterId) cancelEnrollmentInvite(eid);
    }
    desiredSlotEnvByCluster.delete(clusterId);
    await vault.deleteCluster(clusterId);
    await refreshCacheFromStore();
    log(`[cluster] Deleted cluster ${clusterId} from vault`);
    return true;
  }

  async function exportClusterBackup(clusterIdOrAll, passphrase, opts = {}) {
    return await vault.exportClusterBackup(clusterIdOrAll, passphrase, opts);
  }

  async function importClusterBackup(blobText, passphrase, opts = {}) {
    const res = await vault.importClusterBackup(blobText, passphrase, opts);
    await refreshCacheFromStore();
    log(`[cluster] Restored ${res.count} cluster(s) from encrypted backup`);
    return res;
  }

  // --------------------------------------------------------------------------
  // Live Cluster Signaling & P2pHost Integration
  // --------------------------------------------------------------------------

  async function ensureControllerCryptoState(record, { pinTab = false } = {}) {
    const now = currentTimeMs();
    const cert = record.nodeCert;
    const isController = Boolean(record.isController && record.rootKeypair);
    if (!isController) {
      const localRoot =
        typeof vault.getClusterRoot === "function"
          ? await vault.getClusterRoot(record.clusterId)
          : null;
      const memberNeedRenew =
        !cert ||
        !cert.payload ||
        now > cert.payload.expiresAt ||
        cert.payload.expiresAt - now <= MEMBER_CERT_RENEW_WINDOW_MS;
      if (memberNeedRenew && localRoot?.rootKeypair) {
        const updatedMember = await vault.updateCluster(
          record.clusterId,
          (cur) => {
            const rootPubBytes = base64UrlToBytes(localRoot.rootKeypair.rootPubKeyB64);
            const rootSecBytes = base64UrlToBytes(localRoot.rootKeypair.rootSecretKeyB64);
            const nodePubBytes = base64UrlToBytes(cur.nodeIdentity.nodePubKeyB64);
            const prevPayload = cur.nodeCert?.payload || {};
            const role = VALID_NODE_ROLES.includes(prevPayload.role) ? prevPayload.role : "web";
            const variant = VALID_VARIANTS.includes(prevPayload.variant) ? prevPayload.variant : "green";
            const label = validateLabelOrFallback(prevPayload.label, cur.nodeIdentity.nodeId);
            const revEpoch = Math.max(
              Number.isSafeInteger(localRoot.revocationList?.payload?.epoch)
                ? localRoot.revocationList.payload.epoch
                : 1,
              Number.isSafeInteger(cur.revocationList?.payload?.epoch)
                ? cur.revocationList.payload.epoch
                : 1,
              Number.isSafeInteger(prevPayload.revocationEpoch) ? prevPayload.revocationEpoch : 1
            );
            const newCert = signNodeCertificate(rootSecBytes, rootPubBytes, {
              clusterId: cur.clusterId,
              nodePubKeyBytes: nodePubBytes,
              label,
              role,
              variant,
              meshIp: prevPayload.meshIp || "",
              allowedPorts: Array.isArray(prevPayload.allowedPorts)
                ? prevPayload.allowedPorts
                : defaultAllowedPortsForRole(role),
              issuedAt: now,
              notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
              expiresAt: now + DEFAULT_MEMBER_CERT_DAYS * 24 * 60 * 60 * 1000,
              revocationEpoch: revEpoch,
            });
            return {
              ...cur,
              nodeCert: newCert,
              knownNodes: {
                ...(cur.knownNodes || {}),
                [cur.nodeIdentity.nodeId]: {
                  ...(cur.knownNodes?.[cur.nodeIdentity.nodeId] || {}),
                  nodeId: cur.nodeIdentity.nodeId,
                  label,
                  role,
                  variant,
                  expiresAt: newCert.payload.expiresAt,
                },
              },
            };
          },
          { nodeId: record.nodeIdentity.nodeId, pinTab }
        );
        cachedClusters = await vault.listClusters();
        log(`[cluster] Renewed 30d member certificate locally for ${record.nodeIdentity.nodeId}`);
        return updatedMember;
      }
      if (!cert || !cert.payload || now > cert.payload.expiresAt) {
        throw new Error("Node certificate has expired. Re-enroll this node from the Control Plane.");
      }
      return record;
    }

    const certLifetime =
      cert?.payload &&
      Number.isSafeInteger(cert.payload.expiresAt) &&
      Number.isSafeInteger(cert.payload.issuedAt)
        ? cert.payload.expiresAt - cert.payload.issuedAt
        : 0;
    const isLegacyOverlong = certLifetime > resolvedControlCertTtlMs;
    const needCertRenew =
      !cert ||
      !cert.payload ||
      now > cert.payload.expiresAt ||
      cert.payload.expiresAt - now <= resolvedControlCertRenewWindowMs ||
      isLegacyOverlong;
    const needViewerKeyPolicy = !record.viewerKeyPolicy && Boolean(record.viewerKey);
    if (!needCertRenew && !needViewerKeyPolicy) {
      return record;
    }

    const updated = await vault.updateCluster(
      record.clusterId,
      (cur) => {
        const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
        const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
        const next = { ...cur };
        if (needCertRenew) {
          const nodePubBytes = base64UrlToBytes(cur.nodeIdentity.nodePubKeyB64);
          const label = cur.nodeCert?.payload?.label || "node-1";
          const variant = cur.nodeCert?.payload?.variant || "blue";
          next.nodeCert = signNodeCertificate(rootSecBytes, rootPubBytes, {
            clusterId: cur.clusterId,
            nodePubKeyBytes: nodePubBytes,
            label,
            role: "control",
            variant,
            meshIp: cur.nodeCert?.payload?.meshIp || "10.42.0.1",
            allowedPorts: defaultAllowedPortsForRole("control"),
            issuedAt: now,
            notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
            expiresAt: now + resolvedControlCertTtlMs,
            revocationEpoch: cur.revocationList?.payload?.epoch || 1,
          });
          next.knownNodes = {
            ...(cur.knownNodes || {}),
            [cur.nodeIdentity.nodeId]: {
              ...(cur.knownNodes?.[cur.nodeIdentity.nodeId] || {}),
              nodeId: cur.nodeIdentity.nodeId,
              label,
              role: "control",
              variant,
              expiresAt: next.nodeCert.payload.expiresAt,
            },
          };
        }
        if (needViewerKeyPolicy && cur.viewerKey) {
          const ep = Math.max(1, Number(cur.viewerKeyEpoch) || 1);
          next.viewerKeyEpoch = ep;
          next.viewerKeyPolicy = signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
            clusterId: cur.clusterId,
            keyEpoch: ep,
            viewerKnockHash: computeClusterViewerKnockHash(cur.clusterId, cur.viewerKey),
            updatedAt: now,
          });
        }
        return next;
      },
      { nodeId: record.nodeIdentity.nodeId, pinTab }
    );
    cachedClusters = await vault.listClusters();
    return updated;
  }

  function scheduleControllerCertRenewal(record, gen, { delayOverrideMs = null } = {}) {
    if (certRenewTimer) {
      clearTimeout(certRenewTimer);
      certRenewTimer = null;
    }
    if (gen !== clusterSessionGen || intentionalDisconnect) return;
    if (!record || !record.isController || !record.rootKeypair) return;
    const expiresAt = record.nodeCert?.payload?.expiresAt;
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= 0) return;

    const renewAt = expiresAt - resolvedControlCertRenewWindowMs;
    const rawDelay =
      Number.isFinite(delayOverrideMs) && delayOverrideMs >= 0
        ? delayOverrideMs
        : renewAt - currentTimeMs();
    const delayMs = rawDelay <= 0 ? 25 : Math.min(rawDelay, MAX_TIMER_DELAY_MS);
    const cid = record.clusterId;
    const nid = record.nodeIdentity?.nodeId || activeNodeId;

    certRenewTimer = setTimeout(() => {
      certRenewTimer = null;
      if (gen !== clusterSessionGen || intentionalDisconnect || activeClusterId !== cid) return;
      void (async () => {
        try {
          const latestRec = await vault.getCluster(cid, { nodeId: nid });
          if (gen !== clusterSessionGen || intentionalDisconnect || !latestRec) return;
          const latestExp = latestRec.nodeCert?.payload?.expiresAt || 0;
          const serverSynced =
            connectionState !== "connected" ||
            (serverConfirmedCertExpiresAt > 0 && latestExp <= serverConfirmedCertExpiresAt);
          if (serverSynced && latestExp - currentTimeMs() > resolvedControlCertRenewWindowMs) {
            scheduleControllerCertRenewal(latestRec, gen);
            return;
          }
          const refreshed =
            latestExp - currentTimeMs() > resolvedControlCertRenewWindowMs
              ? latestRec
              : await ensureControllerCryptoState(latestRec, { pinTab: false });
          if (gen !== clusterSessionGen || intentionalDisconnect) return;
          if (refreshed?.nodeCert) {
            const refreshedExp = refreshed.nodeCert.payload?.expiresAt || 0;
            clusterMesh?.updateLocalCert?.(refreshed.nodeCert);
            emitState();
            log(`[cluster] Proactively renewed controller certificate for ${cid}`);
            if (connectionState === "connected") {
              if (clusterWs && clusterWs.readyState === 1) {
                // Hot-refresh node certificate in-band and wait for cluster-node-cert-updated ack
                clearPendingCertUpdate();
                pendingCertUpdateExpiresAt = refreshedExp;
                pendingCertUpdatePrevExpiresAt = Math.min(
                  latestExp,
                  serverConfirmedCertExpiresAt || latestExp
                );
                pendingCertUpdateRecord = refreshed;
                certUpdateAckTimer = setTimeout(() => {
                  certUpdateAckTimer = null;
                  if (
                    gen !== clusterSessionGen ||
                    intentionalDisconnect ||
                    activeClusterId !== cid ||
                    pendingCertUpdateExpiresAt !== refreshedExp
                  ) {
                    return;
                  }
                  certUpdateConsecutiveFailures += 1;
                  clearPendingCertUpdate();
                  log(`[cluster] Timed out waiting for certificate update ack for ${cid}`);
                  if (connectionState === "connected" && typeof activeOpenSocketFn === "function") {
                    activeOpenSocketFn(true, { forceReplaceOpenWs: true });
                  }
                  scheduleControllerCertRenewal(refreshed, gen, {
                    delayOverrideMs: resolvedCertRenewRetryDelayMs,
                  });
                }, resolvedCertUpdateAckTimeoutMs);
                certUpdateAckTimer.unref?.();
                sendClusterWs({
                  type: "cluster-node-cert-update",
                  nodeCert: refreshed.nodeCert,
                });
                return;
              }
              if (typeof activeOpenSocketFn === "function") {
                activeOpenSocketFn(true, { forceReplaceOpenWs: true });
                scheduleControllerCertRenewal(refreshed, gen, {
                  delayOverrideMs: resolvedCertRenewRetryDelayMs,
                });
                return;
              }
            }
            if (refreshedExp > latestExp) {
              scheduleControllerCertRenewal(refreshed, gen);
            } else {
              scheduleControllerCertRenewal(refreshed, gen, {
                delayOverrideMs: resolvedCertRenewRetryDelayMs,
              });
            }
          }
        } catch (err) {
          log(`[cluster] Proactive controller certificate renewal failed (${err?.message || err})`);
          if (gen === clusterSessionGen && !intentionalDisconnect && activeClusterId === cid) {
            scheduleControllerCertRenewal(record, gen, {
              delayOverrideMs: resolvedCertRenewRetryDelayMs,
            });
          }
        }
      })();
    }, delayMs);
    certRenewTimer.unref?.();
  }

  function ensureP2pHostInstance() {
    if (p2pHost) return p2pHost;
    if (typeof createP2pHost !== "function") return null;
    p2pHost = createP2pHost({
      vm: currentVm,
      getVm: () => currentVm,
      approvalMode: currentApprovalMode,
      onStateChange: (st) => {
        localViewerCount = Number(st?.viewerCount) || 0;
        activePeers = Array.isArray(st?.activePeers) ? st.activePeers.map((p) => ({ ...p })) : [];
        pendingPeers = Array.isArray(st?.pendingPeers) ? st.pendingPeers.map((p) => ({ ...p })) : [];
        if (
          connectionState === "error" &&
          localViewerCount === 0 &&
          (heldNodeLock || activeOpenSocketFn || certRenewTimer || certUpdateAckTimer || codeSyncEngine)
        ) {
          clearClusterTimers();
          releaseActiveNodeLock();
          activeOpenSocketFn = null;
          if (p2pHost) {
            try { p2pHost.stop(); } catch {}
          }
          if (clusterMesh) {
            try { clusterMesh.stop(); } catch {}
          }
          destroyCodeSyncEngine();
        }
        emitState();
      },
      onLog: (line) => log(line),
    });
    return p2pHost;
  }

  function setApprovalMode(mode) {
    currentApprovalMode = mode === "open" ? "open" : "approval";
    if (p2pHost && typeof p2pHost.setApprovalMode === "function") {
      p2pHost.setApprovalMode(currentApprovalMode);
    }
    const activeRec = getActiveRecordCached();
    if (
      activeClusterId &&
      activeRec &&
      activeRec.isController &&
      activeRec.approvalMode !== currentApprovalMode
    ) {
      const targetCid = activeClusterId;
      const targetNid = activeNodeId;
      const nextMode = currentApprovalMode;
      void vault
        .updateCluster(
          targetCid,
          (cur) => (cur.approvalMode === nextMode ? null : { ...cur, approvalMode: nextMode }),
          { nodeId: targetNid, pinTab: false }
        )
        .then(async () => {
          cachedClusters = await vault.listClusters();
          emitState();
        })
        .catch(() => {});
    }
    emitState();
    return currentApprovalMode;
  }

  function admitPeer(peerId) {
    if (!p2pHost || typeof p2pHost.admitPeer !== "function") return false;
    return p2pHost.admitPeer(peerId);
  }

  function denyPeer(peerId, reason = "declined") {
    if (!p2pHost || typeof p2pHost.denyPeer !== "function") return false;
    return p2pHost.denyPeer(peerId, reason);
  }

  function admitAllPending(expectedPeerIds = null) {
    if (!p2pHost || typeof p2pHost.admitAllPending !== "function") return 0;
    return p2pHost.admitAllPending(expectedPeerIds);
  }

  async function kickPeer(peerId) {
    if (!p2pHost || typeof p2pHost.kickPeer !== "function") return false;
    return await p2pHost.kickPeer(peerId);
  }

  function getActivePeers() {
    return activePeers.map((p) => ({ ...p }));
  }

  function getPendingPeers() {
    return pendingPeers.map((p) => ({ ...p }));
  }

  function disconnectCluster({ keepError = false, preserveLockForClusterId = null } = {}) {
    intentionalDisconnect = true;
    clusterSessionGen++;
    clusterConnectAttemptSeq++;
    stopSharingInFlight = null;
    serverConfirmedCertExpiresAt = 0;
    certUpdateConsecutiveFailures = 0;
    clearClusterTimers();
    clusterReconnectAttempt = 0;
    activeOpenSocketFn = null;

    // Cancel any pending connectCluster() or resumeSignaling() promises so callers never hang
    const cancelPending = pendingConnectReject;
    pendingConnectReject = null;

    const ws = clusterWs;
    clusterWs = null;
    if (ws) {
      try {
        ws.close(1000, "Node disconnected");
      } catch {}
    }

    const keepCurrentLock = Boolean(
      preserveLockForClusterId &&
        heldNodeLock &&
        heldNodeLock.clusterId === preserveLockForClusterId
    );
    if (!keepCurrentLock) {
      releaseActiveNodeLock();
    }

    if (p2pHost) {
      try {
        p2pHost.stop();
      } catch {}
    }
    if (clusterMesh) {
      try {
        clusterMesh.stop();
      } catch {}
    }
    destroyCodeSyncEngine();
    localViewerCount = 0;
    activePeers = [];
    pendingPeers = [];
    liveNodes = [];
    localDraining = false;
    connectionState = keepError ? "error" : "offline";
    if (!keepError) {
      lastError = null;
    }
    emitState();

    const cancelErr = new Error(lastError || "Cluster connection cancelled");
    flushResumeWaiters({ ok: false, error: cancelErr });
    if (typeof cancelPending === "function") {
      cancelPending(cancelErr);
    }
  }

  function stopSharing({ sync = false } = {}) {
    if (connectionState === "offline" && localViewerCount === 0) {
      releaseActiveNodeLock();
      return Promise.resolve({ mode: "offline", remainingNodes: 0 });
    }
    const otherNodes = liveNodes.filter(
      (n) => n && typeof n.nodeId === "string" && n.nodeId !== activeNodeId
    );
    const otherWebNodes = otherNodes.filter(
      (n) => n.serveWeb !== false && canRoleServeWeb(n.role || "web") && !n.draining
    );

    if (sync) {
      // Synchronous teardown path for pagehide unload and bfcache freeze
      intentionalDisconnect = true;
      if (otherNodes.length >= 1 && otherWebNodes.length > 0) {
        const activeRec = getActiveRecordCached();
        sendClusterWs({
          type: "cluster-node-state",
          draining: false,
          serveWeb: false,
          viewerKeyEpoch: activeRec?.viewerKeyEpoch || 0,
        });
        if (p2pHost) {
          try {
            if (typeof p2pHost.stopWithByeSync === "function") {
              p2pHost.stopWithByeSync("reroute", { denyPendingReason: "reroute" });
            } else {
              p2pHost.stop();
            }
          } catch {}
        }
        sendClusterWs({ type: "cluster-node-stop" });
      } else {
        sendClusterWs({ type: "cluster-node-stop" });
        if (p2pHost) {
          try {
            if (typeof p2pHost.stopWithByeSync === "function") {
              p2pHost.stopWithByeSync("host-stopped");
            } else {
              p2pHost.stop();
            }
          } catch {}
        }
      }
      disconnectCluster();
      return Promise.resolve({
        mode: "disconnected",
        remainingNodes: otherNodes.length,
        remainingWebNodes: otherWebNodes.length,
      });
    }

    if (stopSharingInFlight) {
      return stopSharingInFlight;
    }

    const op = (async () => {
      const stopGen = clusterSessionGen;
      // At 2+ live nodes, stop web serving from this tab while keeping mesh, code sync, and Postgres alive
      if (connectionState === "connected" && otherNodes.length >= 1) {
        serveWebFlag = false;
        localDraining = false;
        const activeRec = getActiveRecordCached();
        sendClusterWs({
          type: "cluster-node-state",
          draining: false,
          serveWeb: false,
          viewerKeyEpoch: activeRec?.viewerKeyEpoch || 0,
        });
        const byeReason = otherWebNodes.length > 0 ? "reroute" : "host-stopped";
        const denyPendingReason = otherWebNodes.length > 0 ? "reroute" : "declined";
        if (p2pHost) {
          try {
            if (typeof p2pHost.stopWithBye === "function") {
              await p2pHost.stopWithBye(byeReason, { denyPendingReason });
            } else {
              p2pHost.stop();
            }
          } catch {}
        }
        if (stopGen === clusterSessionGen && !serveWebFlag) {
          localViewerCount = 0;
          activePeers = [];
          pendingPeers = [];
          emitState();
          log("[cluster] Stopped serving web traffic from this tab while staying connected to cluster mesh");
        }
        return {
          mode: "serving_stopped",
          remainingNodes: otherNodes.length,
          remainingWebNodes: otherWebNodes.length,
        };
      }

      // 1-node stop marks intentionalDisconnect first to prevent reconnect flash during BYE drain
      intentionalDisconnect = true;
      sendClusterWs({ type: "cluster-node-stop" });
      if (p2pHost) {
        try {
          if (typeof p2pHost.stopWithBye === "function") {
            await p2pHost.stopWithBye("host-stopped");
          } else {
            p2pHost.stop();
          }
        } catch {}
      }
      if (stopGen === clusterSessionGen) {
        disconnectCluster();
      }
      return { mode: "disconnected", remainingNodes: 0 };
    })().finally(() => {
      if (stopSharingInFlight === op) {
        stopSharingInFlight = null;
      }
    });
    stopSharingInFlight = op;
    return op;
  }

  async function resumeSignaling(clusterId = activeClusterId) {
    if (!clusterId) {
      throw new Error("Select or create a cluster first");
    }
    if (activeClusterId !== clusterId || !activeOpenSocketFn || intentionalDisconnect) {
      return await connectCluster(clusterId, {
        serveWeb: serveWebFlag,
        approvalMode: currentApprovalMode,
      });
    }
    if (connectionState === "connected" && clusterWs && clusterWs.readyState === 1) {
      return getState();
    }
    if (connectionState === "connecting") {
      return await new Promise((resolve, reject) => {
        pendingResumeWaiters.push({ resolve, reject });
      });
    }
    clusterReconnectAttempt = 0;
    lastError = null;
    connectionState = "connecting";
    emitState();
    return await new Promise((resolve, reject) => {
      pendingResumeWaiters.push({ resolve, reject });
      activeOpenSocketFn(true, { forceReplaceOpenWs: true, fromResumeSignaling: true });
    });
  }

  async function applyIncomingPolicyIfNewer(clusterId, incomingPolicy) {
    if (!incomingPolicy || typeof incomingPolicy !== "object" || !incomingPolicy.payload) return;
    const cached = cachedClusters.find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.routingPolicy?.payload?.policyEpoch || 0;
    const incomingEpoch = incomingPolicy.payload.policyEpoch;
    // Fast-path skip without ML-DSA-87 verify or store write when epoch has not strictly increased
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) {
      return;
    }

    const check = verifyRoutingPolicy(incomingPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid routing policy (${check.error})`);
      return;
    }

    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.routingPolicy?.payload?.policyEpoch || 0;
        if (check.payload.policyEpoch <= curEp) return null;
        return { ...cur, routingPolicy: incomingPolicy };
      },
      { nodeId: activeNodeId, pinTab: false }
    );
    cachedClusters = await vault.listClusters();
    if (activeClusterId === clusterId) {
      codeSyncEngine?.handleRoutingPolicyUpdate?.(incomingPolicy);
    }
  }

  async function applyIncomingRevocationIfNewer(clusterId, incomingRevList) {
    if (!incomingRevList || typeof incomingRevList !== "object" || !incomingRevList.payload) return null;
    const cached = cachedClusters.find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.revocationList?.payload?.epoch || 0;
    const incomingEpoch = incomingRevList.payload.epoch;
    // Fast-path skip without ML-DSA-87 verify or store write when epoch has not strictly increased
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) {
      return null;
    }

    const expectedRootPubHash = resolveRecordRootPubHash(cached);
    if (!expectedRootPubHash) {
      log("[cluster] Ignored revocation list (missing expectedRootPubHash)");
      return null;
    }
    const check = verifyRevocationList(incomingRevList, {
      expectedClusterId: clusterId,
      expectedRootPubHash,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid revocation list (${check.error})`);
      return null;
    }

    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.revocationList?.payload?.epoch || 0;
        if (check.payload.epoch <= curEp) return null;
        return { ...cur, revocationList: incomingRevList };
      },
      { nodeId: activeNodeId, pinTab: false }
    );
    cachedClusters = await vault.listClusters();
    return incomingRevList;
  }

  function localViewerKeyMatchesPolicy(clusterId, viewerKey, viewerKeyPolicy) {
    if (typeof clusterId !== "string" || typeof viewerKey !== "string" || !viewerKey) return false;
    const expectedHash = viewerKeyPolicy?.payload?.viewerKnockHash;
    if (typeof expectedHash !== "string" || !expectedHash) return true;
    return computeClusterViewerKnockHash(clusterId, viewerKey) === expectedHash;
  }

  async function applyIncomingViewerKeyPolicyIfNewer(clusterId, incomingVkPolicy) {
    if (!incomingVkPolicy || typeof incomingVkPolicy !== "object" || !incomingVkPolicy.payload) return;
    const cached = cachedClusters.find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.viewerKeyPolicy?.payload?.keyEpoch || 0;
    const incomingEpoch = incomingVkPolicy.payload.keyEpoch;
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) {
      return;
    }

    const check = verifyViewerKeyPolicy(incomingVkPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid viewer key policy (${check.error})`);
      return;
    }

    let staleMemberKeyDetected = false;
    let heldMemberKeyEpoch = 0;
    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.viewerKeyPolicy?.payload?.keyEpoch || 0;
        if (check.payload.keyEpoch <= curEp) return null;
        const keyMatches =
          Boolean(cur.viewerKey) &&
          computeClusterViewerKnockHash(clusterId, cur.viewerKey) === check.payload.viewerKnockHash;
        if (!cur.isController && !keyMatches) {
          staleMemberKeyDetected = true;
          heldMemberKeyEpoch = cur.viewerKeyEpoch || 1;
        }
        return {
          ...cur,
          viewerKeyPolicy: incomingVkPolicy,
          viewerKeyEpoch: keyMatches ? check.payload.keyEpoch : (cur.viewerKeyEpoch || 0),
        };
      },
      { nodeId: activeNodeId, pinTab: false }
    );
    cachedClusters = await vault.listClusters();
    if (staleMemberKeyDetected && activeClusterId === clusterId) {
      serveWebFlag = false;
      if (p2pHost && typeof p2pHost.disconnectAllPeers === "function") {
        p2pHost.disconnectAllPeers("Cluster viewer key rotated");
      }
      sendClusterWs({
        type: "cluster-node-state",
        draining: localDraining,
        serveWeb: false,
        viewerKeyEpoch: heldMemberKeyEpoch,
      });
      log("[cluster] Viewer key rotated on controller; paused web serving on this member until re-enrolled with new key");
      emitState();
    }
  }

  async function refreshKnownNodesFromTopology(clusterId, nodesList) {
    if (!Array.isArray(nodesList) || nodesList.length === 0) return;
    const curRec =
      cachedClusters.find((c) => c.clusterId === clusterId) ||
      (await vault.getCluster(clusterId, { nodeId: activeNodeId }));
    const known = curRec?.knownNodes || {};
    const unknownPeers = nodesList.filter(
      (n) => n && typeof n.nodeId === "string" && NODE_ID_RE.test(n.nodeId) && !known[n.nodeId]
    );
    if (unknownPeers.length === 0) return;

    await vault
      .updateCluster(
        clusterId,
        (cur) => {
          const nextKnown = { ...(cur.knownNodes || {}) };
          let changed = false;
          for (const peer of unknownPeers) {
            if (!nextKnown[peer.nodeId]) {
              nextKnown[peer.nodeId] = {
                nodeId: peer.nodeId,
                label: validateLabelOrFallback(peer.label, peer.nodeId),
                role: VALID_NODE_ROLES.includes(peer.role) ? peer.role : "web",
                variant: VALID_VARIANTS.includes(peer.variant) ? peer.variant : "blue",
                ...(Number.isSafeInteger(peer.expiresAt) ? { expiresAt: peer.expiresAt } : {}),
              };
              changed = true;
            }
          }
          return changed ? { ...cur, knownNodes: nextKnown } : null;
        },
        { nodeId: activeNodeId, pinTab: false }
      )
      .catch(() => {});
    cachedClusters = await vault.listClusters();
  }

  async function connectCluster(
    clusterId = activeClusterId,
    { serveWeb = true, approvalMode: nextApprovalMode = undefined, nodeId: explicitNodeId = null } = {}
  ) {
    if (!clusterId) {
      throw new Error("Select or create a cluster first");
    }
    if (nextApprovalMode !== undefined) {
      currentApprovalMode = nextApprovalMode === "approval" ? "approval" : "open";
    }

    // Re-enable web serving in-place on a 2+ node tab without disrupting mesh, code sync, or PG
    if (
      connectionState === "connected" &&
      activeClusterId === clusterId &&
      !serveWebFlag &&
      serveWeb === true &&
      (!explicitNodeId || explicitNodeId === activeNodeId)
    ) {
      const activeRec =
        (await vault.getCluster(clusterId, { nodeId: activeNodeId })) || getActiveRecordCached();
      const role = activeRec?.nodeCert?.payload?.role || "web";
      const keyMatches =
        activeRec &&
        localViewerKeyMatchesPolicy(clusterId, activeRec.viewerKey, activeRec.viewerKeyPolicy);
      if (
        connectionState === "connected" &&
        activeClusterId === clusterId &&
        canRoleServeWeb(role) &&
        keyMatches
      ) {
        serveWebFlag = true;
        stopSharingInFlight = null;
        const host = ensureP2pHostInstance();
        if (host) {
          host.startClusterNodeMode({
            clusterId,
            secret: activeRec.viewerKey,
            iceServers: activeIceServers,
            shareUrl: formatClusterShareUrl(clusterId, activeRec.viewerKey),
            approvalMode: currentApprovalMode,
            sendSignal: (peerId, payload) =>
              sendClusterWs({ type: "signal", target: peerId, payload }),
          });
        }
        sendClusterWs({
          type: "cluster-node-state",
          draining: localDraining,
          serveWeb: true,
          viewerKeyEpoch: activeRec.viewerKeyEpoch || 0,
        });
        emitState();
        return getState();
      }
    }

    // Reject previous connection cleanly while preserving a pre-probed lock for this same cluster
    const preservePreProbedLock =
      connectionState === "offline" &&
      heldNodeLock &&
      heldNodeLock.clusterId === clusterId &&
      (!explicitNodeId || heldNodeLock.nodeId === explicitNodeId);
    disconnectCluster({
      preserveLockForClusterId: preservePreProbedLock ? clusterId : null,
    });
    const myAttemptSeq = ++clusterConnectAttemptSeq;

    // Build candidate nodeIds for atomic ifAvailable Web Lock probing
    let candidateNodeIds = [];
    if (explicitNodeId && NODE_ID_RE.test(explicitNodeId)) {
      candidateNodeIds = [explicitNodeId];
    } else if (typeof vault.listClusterNodes === "function") {
      const allNodes = await vault.listClusterNodes(clusterId);
      if (myAttemptSeq !== clusterConnectAttemptSeq) {
        releaseActiveNodeLock();
        throw new Error("Cluster connection cancelled");
      }
      const existingNodeIds = new Set(
        allNodes
          .map((n) => n?.nodeIdentity?.nodeId)
          .filter((id) => typeof id === "string" && NODE_ID_RE.test(id))
      );
      const pinnedId =
        typeof vault.getTabNodePin === "function" ? vault.getTabNodePin(clusterId) : null;
      if (pinnedId && NODE_ID_RE.test(pinnedId)) {
        if (existingNodeIds.has(pinnedId)) {
          candidateNodeIds = [pinnedId];
        } else if (typeof vault.setTabNodePin === "function") {
          // Clear stale tab pin that no longer exists in this vault before falling back
          vault.setTabNodePin(clusterId, null);
        }
      }
      if (candidateNodeIds.length === 0 && allNodes.length > 0) {
        const sorted = [...allNodes].sort((a, b) => {
          if (a.isController && !b.isController) return -1;
          if (!a.isController && b.isController) return 1;
          return (b.updatedAt || 0) - (a.updatedAt || 0);
        });
        candidateNodeIds = sorted
          .map((n) => n?.nodeIdentity?.nodeId)
          .filter((id) => typeof id === "string" && NODE_ID_RE.test(id));
      }
    } else {
      const pinnedId =
        typeof vault.getTabNodePin === "function" ? vault.getTabNodePin(clusterId) : null;
      if (pinnedId && NODE_ID_RE.test(pinnedId)) {
        candidateNodeIds = [pinnedId];
      }
    }

    if (candidateNodeIds.length === 0) {
      const fallbackRec = await vault.getCluster(clusterId, { nodeId: explicitNodeId });
      if (myAttemptSeq !== clusterConnectAttemptSeq) {
        releaseActiveNodeLock();
        throw new Error("Cluster connection cancelled");
      }
      if (!fallbackRec) {
        releaseActiveNodeLock();
        throw new Error("Cluster not found in vault");
      }
      candidateNodeIds = [fallbackRec.nodeIdentity.nodeId];
    }

    // Drop any preserved lock that is not in the validated candidate list
    if (
      heldNodeLock &&
      (heldNodeLock.clusterId !== clusterId || !candidateNodeIds.includes(heldNodeLock.nodeId))
    ) {
      releaseActiveNodeLock();
    }

    const lockRes = await acquireFirstAvailableNodeLock(clusterId, candidateNodeIds, {
      isCancelled: () => myAttemptSeq !== clusterConnectAttemptSeq,
    });
    if (myAttemptSeq !== clusterConnectAttemptSeq || lockRes.cancelled) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }
    if (!lockRes.acquired || !lockRes.nodeId) {
      const msg = "This node is already connected in another tab";
      connectionState = "error";
      lastError = msg;
      emitState();
      throw new Error(msg);
    }

    let record = await vault.getCluster(clusterId, { nodeId: lockRes.nodeId });
    if (myAttemptSeq !== clusterConnectAttemptSeq) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }
    if (!record) {
      releaseActiveNodeLock();
      throw new Error("Cluster not found in vault");
    }
    if (record.nodeIdentity?.nodeId !== lockRes.nodeId) {
      releaseActiveNodeLock();
      throw new Error("Cluster node lock mismatch");
    }

    // Pin tab ownership ONLY after acquiring the lock and verifying exact record match
    if (typeof vault.setTabNodePin === "function") {
      vault.setTabNodePin(clusterId, lockRes.nodeId);
    }
    record = await ensureControllerCryptoState(record, { pinTab: false });
    if (myAttemptSeq !== clusterConnectAttemptSeq) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }

    const isEphem = Boolean(
      typeof vault.isEphemeralCluster === "function" && vault.isEphemeralCluster(clusterId)
    );
    if (!isEphem) {
      await vault.setActiveClusterId(clusterId);
      if (myAttemptSeq !== clusterConnectAttemptSeq) {
        releaseActiveNodeLock();
        throw new Error("Cluster connection cancelled");
      }
    }
    activeClusterId = clusterId;
    activeNodeId = record.nodeIdentity.nodeId;
    intentionalDisconnect = false;
    const myGen = ++clusterSessionGen;
    const role = record.nodeCert?.payload?.role || "web";
    // HIGH-1 least privilege ensures db/worker nodes NEVER advertise serveWeb true
    serveWebFlag = Boolean(serveWeb) && canRoleServeWeb(role) && Boolean(record.viewerKey);
    localDraining = false;
    connectionState = "connecting";
    lastError = null;
    await refreshCacheFromStore();
    if (myAttemptSeq !== clusterConnectAttemptSeq) {
      releaseActiveNodeLock();
      throw new Error("Cluster connection cancelled");
    }

    const wsUrl = buildWsUrl(resolvedSignalUrl(), {
      cluster: clusterId,
      role: "node",
    });

    return await new Promise((resolve, reject) => {
      let settled = false;

      const finishResolve = (val) => {
        if (settled) return;
        settled = true;
        if (pendingConnectReject === finishReject) pendingConnectReject = null;
        resolve(val);
      };

      const finishReject = (err) => {
        if (settled) return;
        settled = true;
        if (pendingConnectReject === finishReject) pendingConnectReject = null;
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      pendingConnectReject = finishReject;

      const openSocket = (isReconnect = false, { forceReplaceOpenWs = false } = {}) => {
        if (myGen !== clusterSessionGen || intentionalDisconnect) return;
        clearClusterTimers({ keepCertRenew: true });
        const prevWs = forceReplaceOpenWs ? clusterWs : null;
        if (prevWs) {
          prevWs._phxSuperseded = true;
          try { prevWs.close(1000, "Signaling reconnected"); } catch {}
        }
        let ready = false;
        let closeHandled = false;
        let sentAuthCertExpiresAt = 0;
        const ws = new WsCtor(wsUrl);
        clusterWs = ws;

        clusterConnectTimer = setTimeout(() => {
          clusterConnectTimer = null;
          if (myGen !== clusterSessionGen || ready || closeHandled || ws._phxSuperseded) return;
          if (!isReconnect && !settled) {
            closeHandled = true;
            if (clusterWs === ws) {
              if (clusterPingTimer) {
                clearInterval(clusterPingTimer);
                clusterPingTimer = null;
              }
              clearPendingCertUpdate();
              clusterWs = null;
            }
            try { ws.close(); } catch {}
            releaseActiveNodeLock();
            activeOpenSocketFn = null;
            connectionState = "error";
            lastError = "Timed out connecting to cluster signaling";
            emitState();
            const timeoutErr = new Error(lastError);
            flushResumeWaiters({ ok: false, error: timeoutErr });
            finishReject(timeoutErr);
          } else {
            try { ws.close(); } catch {}
            onSocketClosed();
          }
        }, connectTimeoutMs);
        if (isReconnect) clusterConnectTimer.unref?.();

        const startPing = () => {
          if (clusterPingTimer) clearInterval(clusterPingTimer);
          if (!Number.isFinite(pingIntervalMs) || pingIntervalMs <= 0) return;
          clusterMissedPongs = 0;
          clusterPingTimer = setInterval(() => {
            if (myGen !== clusterSessionGen || clusterWs !== ws || ws.readyState !== 1) {
              clearInterval(clusterPingTimer);
              clusterPingTimer = null;
              return;
            }
            if (clusterMissedPongs >= 2) {
              clearInterval(clusterPingTimer);
              clusterPingTimer = null;
              try { ws.close(4000, "Ping timeout"); } catch {}
              onSocketClosed();
              return;
            }
            clusterMissedPongs += 1;
            sendClusterWs({ type: "ping" });
          }, pingIntervalMs);
          clusterPingTimer.unref?.();
        };

        const onSocketClosed = () => {
          if (closeHandled || ws._phxSuperseded) return;
          closeHandled = true;
          if (clusterConnectTimer) {
            clearTimeout(clusterConnectTimer);
            clusterConnectTimer = null;
          }
          if (clusterWs === ws) {
            if (clusterPingTimer) {
              clearInterval(clusterPingTimer);
              clusterPingTimer = null;
            }
            clearPendingCertUpdate();
            clusterWs = null;
          }
          if (myGen !== clusterSessionGen || intentionalDisconnect) return;

          if (!isReconnect && !ready && !settled) {
            releaseActiveNodeLock();
            activeOpenSocketFn = null;
            connectionState = "error";
            lastError = lastError || "Cluster signaling closed before node authenticated";
            emitState();
            const closeErr = new Error(lastError);
            flushResumeWaiters({ ok: false, error: closeErr });
            finishReject(closeErr);
            return;
          }

          const delays = Array.isArray(reconnectDelaysMs) ? reconnectDelaysMs : CLUSTER_RECONNECT_DELAYS_MS;
          if (clusterReconnectAttempt < delays.length) {
            const delayMs = delays[clusterReconnectAttempt++];
            connectionState = "connecting";
            emitState();
            clusterReconnectTimer = setTimeout(() => {
              clusterReconnectTimer = null;
              if (myGen === clusterSessionGen && !intentionalDisconnect) {
                openSocket(true);
              }
            }, delayMs);
            clusterReconnectTimer.unref?.();
          } else if (localViewerCount > 0) {
            // Keep Web Lock, P2pHost, and live viewers running while signaling is offline
            connectionState = "error";
            lastError = "Lost connection to cluster signaling";
            emitState();
            flushResumeWaiters({ ok: false, error: new Error(lastError) });
          } else {
            clearClusterTimers();
            releaseActiveNodeLock();
            activeOpenSocketFn = null;
            if (p2pHost) {
              try { p2pHost.stop(); } catch {}
            }
            if (clusterMesh) {
              try { clusterMesh.stop(); } catch {}
            }
            destroyCodeSyncEngine();
            connectionState = "error";
            lastError = "Lost connection to cluster signaling";
            emitState();
            flushResumeWaiters({ ok: false, error: new Error(lastError) });
          }
        };

        ws.onopen = () => {
          if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) {
            try { ws.close(); } catch {}
            return;
          }
          startPing();
        };

        ws.onmessage = async (ev) => {
          if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
          let msg;
          try {
            msg = JSON.parse(String(ev.data));
          } catch {
            return;
          }
          if (!msg || typeof msg !== "object") return;

          if (msg.type === "pong") {
            clusterMissedPongs = 0;
            return;
          }

          if (msg.type === "cluster-challenge") {
            if (msg.clusterId !== clusterId || typeof msg.nonce !== "string") {
              lastError = "Invalid cluster authentication challenge";
              try { ws.close(1008, "Invalid challenge"); } catch {}
              return;
            }
            try {
              let latestRec = (await vault.getCluster(clusterId, { nodeId: activeNodeId })) || record;
              latestRec = await ensureControllerCryptoState(latestRec, { pinTab: false });
              record = latestRec;
              const nodeSecBytes = base64UrlToBytes(latestRec.nodeIdentity.nodeSecretKeyB64);
              const ts = currentTimeMs();
              const challengeSigB64 = signChallenge(nodeSecBytes, {
                purpose: "signal-node-auth",
                clusterId,
                nodeId: latestRec.nodeIdentity.nodeId,
                nonce: msg.nonce,
                ts,
              });
              const nodeRole = latestRec.nodeCert?.payload?.role || "web";
              const keyMatchesPolicy =
                Boolean(latestRec.viewerKey) &&
                (!latestRec.viewerKeyPolicy?.payload?.viewerKnockHash ||
                  computeClusterViewerKnockHash(clusterId, latestRec.viewerKey) ===
                    latestRec.viewerKeyPolicy.payload.viewerKnockHash);
              const effectiveServeWeb = serveWebFlag && canRoleServeWeb(nodeRole) && keyMatchesPolicy;
              const heldKeyEpoch = Number.isSafeInteger(latestRec.viewerKeyEpoch) && latestRec.viewerKeyEpoch >= 1
                ? latestRec.viewerKeyEpoch
                : latestRec.viewerKey
                  ? 1
                  : 0;
              const isEphemeralNow = Boolean(
                typeof vault.isEphemeralCluster === "function" && vault.isEphemeralCluster(clusterId)
              );
              const authFrame = {
                type: "cluster-node-auth",
                cert: latestRec.nodeCert,
                challengeSigB64,
                ts,
                serveWeb: effectiveServeWeb,
                ephemeral: isEphemeralNow,
                ...(effectiveServeWeb ? { viewerKeyEpoch: heldKeyEpoch } : {}),
              };
              if (nodeRole === "control") {
                if (latestRec.viewerKey) {
                  authFrame.viewerKnockHash = computeClusterViewerKnockHash(clusterId, latestRec.viewerKey);
                }
                if (latestRec.viewerKeyPolicy) {
                  authFrame.viewerKeyPolicy = latestRec.viewerKeyPolicy;
                }
                if (latestRec.routingPolicy) {
                  authFrame.routingPolicy = latestRec.routingPolicy;
                }
                if (latestRec.revocationList) {
                  authFrame.revocationList = latestRec.revocationList;
                }
              }
              sentAuthCertExpiresAt = latestRec.nodeCert?.payload?.expiresAt || 0;
              sendClusterWs(authFrame);
            } catch (err) {
              lastError = err?.message || "Failed to sign cluster challenge";
              try { ws.close(1008, "Challenge signing failed"); } catch {}
            }
            return;
          }

          if (msg.type === "cluster-node-ready") {
            if (clusterConnectTimer) {
              clearTimeout(clusterConnectTimer);
              clusterConnectTimer = null;
            }
            clearPendingCertUpdate();
            certUpdateConsecutiveFailures = 0;
            ready = true;
            clusterReconnectAttempt = 0;
            clusterMissedPongs = 0;
            connectionState = "connected";
            lastError = null;
            if (msg.iceServers) {
              activeIceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
            }
            if (Array.isArray(msg.nodes)) {
              liveNodes = msg.nodes;
            }

            // Start/re-bind P2pHost SYNCHRONOUSLY before ANY await so early
            // peer-joined frames arriving in the very next microtask are NEVER dropped!
            const cachedRec =
              cachedClusters.find(
                (c) => c.clusterId === clusterId && c.nodeIdentity?.nodeId === activeNodeId
              ) || record;
            serverConfirmedCertExpiresAt =
              sentAuthCertExpiresAt || cachedRec?.nodeCert?.payload?.expiresAt || 0;
            const nodeRole = cachedRec?.nodeCert?.payload?.role || "web";
            const readyVkPolicy = msg.viewerKeyPolicy || cachedRec?.viewerKeyPolicy || null;
            const readyKeyMatches = localViewerKeyMatchesPolicy(clusterId, cachedRec?.viewerKey, readyVkPolicy);
            const readyCanServeWeb = serveWebFlag && canRoleServeWeb(nodeRole) && readyKeyMatches;
            if (!readyKeyMatches && canRoleServeWeb(nodeRole) && cachedRec?.viewerKey) {
              serveWebFlag = false;
            }
            if (readyCanServeWeb) {
              const host = ensureP2pHostInstance();
              if (host) {
                host.startClusterNodeMode({
                  clusterId,
                  secret: cachedRec.viewerKey,
                  iceServers: activeIceServers,
                  shareUrl: formatClusterShareUrl(clusterId, cachedRec.viewerKey),
                  approvalMode: currentApprovalMode,
                  sendSignal: (peerId, payload) =>
                    sendClusterWs({ type: "signal", target: peerId, payload }),
                });
              }
            }

            if (localDraining || !readyCanServeWeb) {
              sendClusterWs({
                type: "cluster-node-state",
                draining: localDraining,
                serveWeb: readyCanServeWeb,
                viewerKeyEpoch: cachedRec?.viewerKeyEpoch || 0,
              });
            }

            // Start or reuse Node-to-Node WebRTC Mesh SYNCHRONOUSLY before
            // any await so early node-to-node WebRTC offers are NEVER dropped, and transient
            // signaling WS reconnects preserve live direct BEAM links!
            const meshInst = ensureClusterMeshInstance(cachedRec);
            if (meshInst && cachedRec?.nodeIdentity?.nodeSecretKeyB64 && cachedRec?.nodeCert) {
              try {
                const alreadyActive =
                  typeof meshInst.isActiveFor === "function" &&
                  meshInst.isActiveFor(clusterId, cachedRec.nodeIdentity.nodeId);
                if (!alreadyActive) {
                  meshInst.start({
                    clusterId,
                    nodeId: cachedRec.nodeIdentity.nodeId,
                    role: cachedRec.nodeCert?.payload?.role || "web",
                    nodeCert: cachedRec.nodeCert,
                    nodeSecretKeyB64: cachedRec.nodeIdentity.nodeSecretKeyB64,
                    rootPubHash: resolveRecordRootPubHash(cachedRec),
                    revocationList: cachedRec.revocationList || null,
                    iceServers: activeIceServers,
                  });
                } else {
                  meshInst.updateLocalCert?.(cachedRec.nodeCert);
                }
                if (desiredLocalPgProvider?.active) {
                  try {
                    meshInst.setLocalPgProvider?.(desiredLocalPgProvider);
                  } catch {}
                }
                // Apply ONLY already-verified cached policy synchronously; msg.routingPolicy
                // will be ML-DSA-87 verified via applyIncomingPolicyIfNewer immediately below.
                syncLocalSlotToMesh(cachedRec, cachedRec.routingPolicy);
                const savedSlotEntry = desiredSlotEnvByCluster.get(clusterId) || null;
                if (!alreadyActive && savedSlotEntry?.config && cachedRec.isController) {
                  try {
                    if (typeof meshInst.restoreSlotEnvConfig === "function") {
                      meshInst.restoreSlotEnvConfig(savedSlotEntry.config, savedSlotEntry.localApplied);
                    } else {
                      meshInst.setSlotEnvConfig?.(savedSlotEntry.config);
                    }
                  } catch {}
                }
                meshInst.syncTopology(liveNodes, activeIceServers);
                const syncEngine = ensureCodeSyncEngine(cachedRec, meshInst);
                if (syncEngine && !syncEngine.isStarted?.()) {
                  void syncEngine.start();
                }
              } catch (err) {
                log(`[cluster-mesh] Failed to start mesh (${err?.message || err})`);
              }
            }

            // Verify & persist ONLY signed policy/revocation objects (NEVER trust unsigned msg.revocationEpoch!)
            if (msg.routingPolicy) {
              await applyIncomingPolicyIfNewer(clusterId, msg.routingPolicy);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
              const curForSlot = cachedClusters.find((c) => c.clusterId === clusterId);
              if (curForSlot) syncLocalSlotToMesh(curForSlot, curForSlot.routingPolicy);
            }
            if (msg.revocationList) {
              const verifiedRevList = await applyIncomingRevocationIfNewer(clusterId, msg.revocationList);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
              if (verifiedRevList) {
                clusterMesh?.updateRevocations?.(verifiedRevList);
              }
            }
            if (msg.viewerKeyPolicy) {
              await applyIncomingViewerKeyPolicyIfNewer(clusterId, msg.viewerKeyPolicy);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
            }
            await refreshKnownNodesFromTopology(clusterId, liveNodes);
            if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;

            scheduleControllerCertRenewal(cachedRec, myGen);
            emitState();
            log(`[cluster] Node ${record.nodeIdentity.nodeId} connected to cluster ${clusterId}`);
            const finalState = getState();
            flushResumeWaiters({ ok: true, state: finalState });
            finishResolve(finalState);
            return;
          }

          if (msg.type === "cluster-topology") {
            if (Array.isArray(msg.nodes)) {
              liveNodes = msg.nodes;
            }
            // Ignore unsigned msg.revocationEpoch; verify signed objects only when epoch strictly increases
            if (msg.routingPolicy) {
              await applyIncomingPolicyIfNewer(clusterId, msg.routingPolicy);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
              const curForSlot = cachedClusters.find((c) => c.clusterId === clusterId);
              if (curForSlot) syncLocalSlotToMesh(curForSlot, curForSlot.routingPolicy);
            }
            if (msg.revocationList) {
              const verifiedRevList = await applyIncomingRevocationIfNewer(clusterId, msg.revocationList);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
              if (verifiedRevList) {
                clusterMesh?.updateRevocations?.(verifiedRevList);
              }
            }
            if (msg.viewerKeyPolicy) {
              await applyIncomingViewerKeyPolicyIfNewer(clusterId, msg.viewerKeyPolicy);
              if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
            }
            await refreshKnownNodesFromTopology(clusterId, liveNodes);
            if (myGen !== clusterSessionGen || clusterWs !== ws || intentionalDisconnect) return;
            clusterMesh?.syncTopology?.(liveNodes, activeIceServers);
            emitState();
            return;
          }

          if (msg.type === "cluster-node-cert-updated") {
            if (pendingCertUpdateExpiresAt <= 0) return;
            const ackedExp = Number.isSafeInteger(msg.expiresAt) ? msg.expiresAt : 0;
            if (ackedExp > 0 && ackedExp < pendingCertUpdateExpiresAt) {
              return;
            }
            const confirmedExp = ackedExp || pendingCertUpdateExpiresAt;
            const prevExp = pendingCertUpdatePrevExpiresAt;
            const confirmedRec = pendingCertUpdateRecord || getActiveRecordCached();
            serverConfirmedCertExpiresAt = Math.max(serverConfirmedCertExpiresAt, confirmedExp);
            certUpdateConsecutiveFailures = 0;
            clearPendingCertUpdate();
            if (confirmedRec) {
              if (confirmedExp > prevExp) {
                scheduleControllerCertRenewal(confirmedRec, myGen);
              } else {
                scheduleControllerCertRenewal(confirmedRec, myGen, {
                  delayOverrideMs: resolvedCertRenewRetryDelayMs,
                });
              }
            }
            return;
          }

          if (msg.type === "peer-joined" && typeof msg.peerId === "string") {
            if (serveWebFlag && p2pHost) {
              p2pHost.handleClusterPeerJoined(msg.peerId, {
                iceServers: msg.iceServers || activeIceServers,
              });
            }
            return;
          }

          if (msg.type === "peer-left" && typeof msg.peerId === "string") {
            if (p2pHost) {
              p2pHost.handleClusterPeerLeft(msg.peerId);
            }
            return;
          }

          if (msg.type === "signal" && typeof msg.from === "string") {
            if (NODE_ID_RE.test(msg.from)) {
              void clusterMesh?.handleNodeSignal?.(msg.from, msg.payload);
              return;
            }
            if (p2pHost) {
              p2pHost.handleClusterSignal(msg.from, msg.payload);
            }
            return;
          }

          if (msg.type === "error") {
            const code = String(msg.code || "");
            const errMsg = String(msg.message || code || "Cluster signaling error");
            lastError = errMsg;
            log(`[cluster] Signaling error (${errMsg})`);
            if (
              (code === "cert_update_rejected" || code === "rate_limited") &&
              pendingCertUpdateExpiresAt > 0
            ) {
              const failedRec = pendingCertUpdateRecord || getActiveRecordCached();
              clearPendingCertUpdate();
              if (code === "cert_update_rejected") {
                certUpdateConsecutiveFailures += 1;
              }
              if (
                code === "cert_update_rejected" &&
                certUpdateConsecutiveFailures >= 2 &&
                connectionState === "connected" &&
                typeof activeOpenSocketFn === "function"
              ) {
                activeOpenSocketFn(true, { forceReplaceOpenWs: true });
              }
              if (failedRec) {
                scheduleControllerCertRenewal(failedRec, myGen, {
                  delayOverrideMs: resolvedCertRenewRetryDelayMs,
                });
              }
              emitState();
              return;
            }
            // node_replaced is final (no 2s reconnect ping-pong loop!)
            if (
              code === "node_replaced" ||
              code === "node_revoked" ||
              code === "cert_expired" ||
              code === "cert_invalid" ||
              code === "auth_failed" ||
              code === "forbidden"
            ) {
              disconnectCluster({ keepError: true });
              finishReject(new Error(errMsg));
            } else {
              emitState();
            }
          }
        };

        ws.onerror = () => {
          if (myGen !== clusterSessionGen || ws._phxSuperseded) return;
          if (!ready && !isReconnect && !settled) {
            lastError = "Failed to connect to cluster signaling";
          }
        };

        ws.onclose = () => {
          onSocketClosed();
        };
      };

      activeOpenSocketFn = openSocket;
      openSocket(false);
    });
  }

  async function joinLocalClusterAsMember(
    clusterId = activeClusterId,
    {
      role = "web",
      variant = undefined,
      label = undefined,
      validDays = DEFAULT_MEMBER_CERT_DAYS,
      autoConnect = true,
      approvalMode: memberApprovalMode = undefined,
    } = {}
  ) {
    if (!clusterId || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Select a permanent cluster before adding another tab");
    }
    if (typeof vault.isEphemeralCluster === "function" && vault.isEphemeralCluster(clusterId)) {
      throw new Error("Save this cluster as permanent before adding another tab");
    }
    if (!VALID_NODE_ROLES.includes(role) || role === "control") {
      throw new Error("Local member role must be web, db, or worker");
    }
    const rootRec =
      typeof vault.getClusterRoot === "function" ? await vault.getClusterRoot(clusterId) : null;
    if (!rootRec?.rootKeypair) {
      throw new Error("Unlocked cluster root key is required to add a local member tab");
    }

    const now = currentTimeMs();
    const resolvedVariant =
      variant !== undefined && variant !== null && variant !== ""
        ? variant
        : pickAutoEnrollmentVariant(role, rootRec);
    if (!VALID_VARIANTS.includes(resolvedVariant)) {
      throw new Error("Invalid member variant");
    }
    const cleanLabel = validateLabelOrFallback(label, pickAutoEnrollmentLabel(role, rootRec));
    const boundedDays =
      Number.isFinite(validDays) && validDays >= 1 && validDays <= 365
        ? Math.floor(validDays)
        : DEFAULT_MEMBER_CERT_DAYS;

    const rootPubBytes = base64UrlToBytes(rootRec.rootKeypair.rootPubKeyB64);
    const rootSecBytes = base64UrlToBytes(rootRec.rootKeypair.rootSecretKeyB64);
    const nodeIdentity = generateNodeIdentity(now);
    const nodePubBytes = base64UrlToBytes(nodeIdentity.nodePubKeyB64);
    const webAllowed = canRoleServeWeb(role);
    const revEpoch = Number.isSafeInteger(rootRec.revocationList?.payload?.epoch)
      ? rootRec.revocationList.payload.epoch
      : 1;

    const cert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId,
      nodePubKeyBytes: nodePubBytes,
      label: cleanLabel,
      role,
      variant: resolvedVariant,
      allowedPorts: defaultAllowedPortsForRole(role),
      issuedAt: now,
      notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
      expiresAt: now + boundedDays * 24 * 60 * 60 * 1000,
      revocationEpoch: revEpoch,
    });

    const memberRecord = {
      clusterId,
      name: rootRec.name || `Cluster ${clusterId.slice(0, 8)}`,
      isController: false,
      rootKeypair: null,
      viewerKey: webAllowed ? rootRec.viewerKey : null,
      viewerKeyEpoch: webAllowed
        ? rootRec.viewerKeyEpoch || rootRec.viewerKeyPolicy?.payload?.keyEpoch || 1
        : 0,
      viewerKeyPolicy: webAllowed ? rootRec.viewerKeyPolicy || null : null,
      nodeIdentity: {
        nodeId: nodeIdentity.nodeId,
        nodePubKeyB64: nodeIdentity.nodePubKeyB64,
        nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
      },
      nodeCert: cert,
      routingPolicy: rootRec.routingPolicy || null,
      revocationList: rootRec.revocationList || null,
      knownNodes: {
        ...(rootRec.knownNodes || {}),
        [nodeIdentity.nodeId]: {
          nodeId: nodeIdentity.nodeId,
          label: cleanLabel,
          role,
          variant: resolvedVariant,
          expiresAt: cert.payload.expiresAt,
        },
      },
      createdAt: now,
      updatedAt: now,
    };

    await vault.saveCluster(memberRecord, { pinTab: false });
    await refreshCacheFromStore();
    log(`[cluster] Created local member node ${nodeIdentity.nodeId} (${cleanLabel}) for cluster ${clusterId}`);

    if (autoConnect) {
      await connectCluster(clusterId, {
        serveWeb: webAllowed,
        nodeId: nodeIdentity.nodeId,
        ...(memberApprovalMode !== undefined ? { approvalMode: memberApprovalMode } : {}),
      });
    }

    return {
      clusterId,
      nodeId: nodeIdentity.nodeId,
      cert,
      role,
      variant: resolvedVariant,
      label: cleanLabel,
    };
  }

  // --------------------------------------------------------------------------
  // Control Plane Traffic Router, Revocation, Draining & Key Rotation
  // --------------------------------------------------------------------------

  async function requireControllerRecord(clusterId = activeClusterId) {
    if (!clusterId) {
      throw new Error("No active cluster selected");
    }
    const rec = await vault.getCluster(clusterId);
    if (!rec) {
      throw new Error("Cluster not found in vault");
    }
    if (!rec.isController || !rec.rootKeypair) {
      throw new Error("Only the Cluster Control Plane can perform this action");
    }
    return {
      record: rec,
      rootPubBytes: base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
      rootSecBytes: base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
    };
  }

  async function publishRoutingPolicy(clusterId, buildPolicyFn) {
    let signedPolicy = null;
    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can update routing policy");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      signedPolicy = buildPolicyFn(cur, rootSecBytes, rootPubBytes);
      return { ...cur, routingPolicy: signedPolicy };
    });
    cachedClusters = await vault.listClusters();
    if (activeClusterId === clusterId && connectionState === "connected") {
      const curForSlot = cachedClusters.find((c) => c.clusterId === clusterId);
      if (curForSlot) syncLocalSlotToMesh(curForSlot, signedPolicy);
      sendClusterWs({ type: "cluster-policy-update", routingPolicy: signedPolicy });
    } else if (activeClusterId === clusterId) {
      codeSyncEngine?.handleRoutingPolicyUpdate?.(signedPolicy);
    }
    emitState();
    return signedPolicy;
  }

  async function setBlueGreen(variant, { clusterId = activeClusterId } = {}) {
    if (variant !== "blue" && variant !== "green") {
      throw new Error("Blue-Green active variant must be blue or green");
    }
    await requireControllerRecord(clusterId);
    const pol = await publishRoutingPolicy(clusterId, (cur, rootSecBytes, rootPubBytes) => {
      const p = cur.routingPolicy?.payload || {};
      const nextEpoch = (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1;
      return signRoutingPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        policyEpoch: nextEpoch,
        mode: "blue-green",
        activeVariant: variant,
        weights: variant === "green" ? { blue: 0, green: 100 } : { blue: 100, green: 0 },
        sticky: typeof p.sticky === "boolean" ? p.sticky : true,
        pinnedNodeId: null,
        nodeSlots: p.nodeSlots,
        updatedAt: Date.now(),
      });
    });
    log(`[cluster] Signed Blue/Green policy epoch ${pol.payload.policyEpoch} (${variant} 100%)`);
    return pol;
  }

  async function setAbWeights({ blue = 0, green = 0, canary = undefined } = {}, { clusterId = activeClusterId } = {}) {
    await requireControllerRecord(clusterId);
    const rawWeights = { blue, green };
    if (canary !== undefined && Number(canary) > 0) {
      rawWeights.canary = canary;
    }
    const weights = normalizeAbWeights(rawWeights);
    let activeVariant = "blue";
    let maxWeight = -1;
    for (const v of ["blue", "green", "canary", "primary"]) {
      if (typeof weights[v] === "number" && weights[v] > maxWeight) {
        maxWeight = weights[v];
        activeVariant = v;
      }
    }
    const pol = await publishRoutingPolicy(clusterId, (cur, rootSecBytes, rootPubBytes) => {
      const p = cur.routingPolicy?.payload || {};
      const nextEpoch = (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1;
      return signRoutingPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        policyEpoch: nextEpoch,
        mode: "ab-weighted",
        activeVariant,
        weights,
        sticky: typeof p.sticky === "boolean" ? p.sticky : true,
        pinnedNodeId: null,
        nodeSlots: p.nodeSlots,
        updatedAt: Date.now(),
      });
    });
    log(`[cluster] Signed A/B split policy epoch ${pol.payload.policyEpoch} (blue ${weights.blue || 0}%, green ${weights.green || 0}%)`);
    return pol;
  }

  async function setManualPin(nodeId, { clusterId = activeClusterId } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId for manual pin");
    }
    await requireControllerRecord(clusterId);
    const pol = await publishRoutingPolicy(clusterId, (cur, rootSecBytes, rootPubBytes) => {
      const p = cur.routingPolicy?.payload || {};
      const nextEpoch = (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1;
      return signRoutingPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        policyEpoch: nextEpoch,
        mode: "manual-pin",
        activeVariant: VALID_VARIANTS.includes(p.activeVariant) ? p.activeVariant : "blue",
        weights: p.weights || { blue: 100, green: 0 },
        sticky: typeof p.sticky === "boolean" ? p.sticky : true,
        pinnedNodeId: nodeId,
        nodeSlots: p.nodeSlots,
        updatedAt: Date.now(),
      });
    });
    log(`[cluster] Signed manual-pin policy epoch ${pol.payload.policyEpoch} (${nodeId})`);
    return pol;
  }

  async function setSticky(sticky, { clusterId = activeClusterId } = {}) {
    await requireControllerRecord(clusterId);
    return await publishRoutingPolicy(clusterId, (cur, rootSecBytes, rootPubBytes) => {
      const p = cur.routingPolicy?.payload || {};
      const nextEpoch = (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1;
      return signRoutingPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        policyEpoch: nextEpoch,
        mode: p.mode || "blue-green",
        activeVariant: VALID_VARIANTS.includes(p.activeVariant) ? p.activeVariant : "blue",
        weights: p.weights || { blue: 100, green: 0 },
        sticky: Boolean(sticky),
        pinnedNodeId: p.mode === "manual-pin" ? (p.pinnedNodeId || null) : null,
        nodeSlots: p.nodeSlots,
        updatedAt: Date.now(),
      });
    });
  }

  async function assignNodeSlot(nodeId, slot, { clusterId = activeClusterId } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId for slot assignment");
    }
    if (!isValidTag(slot)) {
      throw new Error("Deployment slot must be a valid tag");
    }
    await requireControllerRecord(clusterId);
    const pol = await publishRoutingPolicy(clusterId, (cur, rootSecBytes, rootPubBytes) => {
      const p = cur.routingPolicy?.payload || {};
      const nextEpoch = (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1;
      const nextSlots = { ...(p.nodeSlots || {}), [nodeId]: slot };
      return signRoutingPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        policyEpoch: nextEpoch,
        mode: p.mode || "blue-green",
        activeVariant: VALID_VARIANTS.includes(p.activeVariant) ? p.activeVariant : "blue",
        weights: p.weights || { blue: 100, green: 0 },
        sticky: typeof p.sticky === "boolean" ? p.sticky : true,
        pinnedNodeId: p.mode === "manual-pin" ? (p.pinnedNodeId || null) : null,
        nodeSlots: nextSlots,
        updatedAt: Date.now(),
      });
    });
    log(`[cluster] Assigned node ${nodeId} to ${slot} slot (policy epoch ${pol.payload.policyEpoch})`);
    return pol;
  }

  function triggerRerouteViewers() {
    const rec = getActiveRecordCached();
    if (!rec || !rec.isController) {
      throw new Error("Only the Cluster Control Plane can trigger viewer migration");
    }
    if (connectionState !== "connected") {
      throw new Error("Connect to the cluster before migrating active viewers");
    }
    const sent = sendClusterWs({ type: "cluster-reroute-viewers" });
    if (sent) {
      log("[cluster] Requested live viewer reroute across cluster");
    }
    return sent;
  }

  async function revokeNode(nodeId, { clusterId = activeClusterId } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId to revoke");
    }
    await requireControllerRecord(clusterId);

    // Increment revocationList.epoch and append nodeId to cumulative
    // revokedNodeIds WITHOUT wiping healthy member nodes or disrupting active viewers.
    let signedRevList = null;
    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can revoke nodes");
      }
      if (nodeId === cur.nodeIdentity.nodeId) {
        throw new Error("Cannot revoke the active control plane node");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      const curRev = cur.revocationList?.payload || { epoch: 0, revokedNodeIds: [] };
      const nextEpoch = (Number.isSafeInteger(curRev.epoch) ? curRev.epoch : 0) + 1;
      const nextRevoked = Array.from(new Set([...(curRev.revokedNodeIds || []), nodeId]));
      const now = Date.now();
      signedRevList = signRevocationList(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        epoch: nextEpoch,
        revokedNodeIds: nextRevoked,
        updatedAt: now,
      });
      const nextKnown = { ...(cur.knownNodes || {}) };
      if (nextKnown[nodeId]) {
        nextKnown[nodeId] = { ...nextKnown[nodeId], revoked: true };
      }
      return {
        ...cur,
        revocationList: signedRevList,
        knownNodes: nextKnown,
      };
    });

    cachedClusters = await vault.listClusters();
    if (activeClusterId === clusterId && connectionState === "connected") {
      sendClusterWs({ type: "cluster-revocation-update", revocationList: signedRevList });
      clusterMesh?.updateRevocations?.(signedRevList);
    }
    liveNodes = liveNodes.filter((n) => n.nodeId !== nodeId);
    emitState();
    log(`[cluster] Revoked node ${nodeId} (revocation epoch ${signedRevList.payload.epoch})`);
    return signedRevList;
  }

  function toggleDrain(draining) {
    localDraining = Boolean(draining);
    const activeRec = getActiveRecordCached();
    const activeRole = activeRec?.nodeCert?.payload?.role || "web";
    const keyMatches =
      activeRec && localViewerKeyMatchesPolicy(activeRec.clusterId, activeRec.viewerKey, activeRec.viewerKeyPolicy);
    const canServeNow = serveWebFlag && canRoleServeWeb(activeRole) && Boolean(keyMatches);
    if (connectionState === "connected") {
      sendClusterWs({
        type: "cluster-node-state",
        draining: localDraining,
        serveWeb: canServeNow,
        viewerKeyEpoch: activeRec?.viewerKeyEpoch || 0,
      });
    }
    emitState();
    log(`[cluster] Local node draining ${localDraining ? "enabled" : "disabled"}`);
    return localDraining;
  }

  async function rotateViewerKey({ clusterId = activeClusterId, disconnectViewers = true } = {}) {
    await requireControllerRecord(clusterId);
    const nextViewerKey = bytesToBase64Url(randomBytes(32));
    const viewerKnockHash = computeClusterViewerKnockHash(clusterId, nextViewerKey);
    let viewerKeyPolicy = null;
    let nextKeyEpoch = 1;

    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can rotate viewer keys");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      const prevEpoch = Math.max(
        Number(cur.viewerKeyEpoch) || 0,
        Number(cur.viewerKeyPolicy?.payload?.keyEpoch) || 0
      );
      nextKeyEpoch = prevEpoch + 1;
      viewerKeyPolicy = signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        keyEpoch: nextKeyEpoch,
        viewerKnockHash,
        updatedAt: Date.now(),
      });
      return {
        ...cur,
        viewerKey: nextViewerKey,
        viewerKeyEpoch: nextKeyEpoch,
        viewerKeyPolicy,
      };
    });

    cachedClusters = await vault.listClusters();
    const shareUrl = getClusterShareUrl(clusterId);

    if (activeClusterId === clusterId && connectionState === "connected") {
      sendClusterWs({
        type: "cluster-viewer-knock-update",
        viewerKnockHash,
        viewerKeyPolicy,
      });
      sendClusterWs({
        type: "cluster-node-state",
        draining: localDraining,
        serveWeb: serveWebFlag,
        viewerKeyEpoch: nextKeyEpoch,
      });
      if (p2pHost) {
        p2pHost.updateClusterSecret(nextViewerKey, {
          shareUrl,
          closeExisting: Boolean(disconnectViewers),
        });
      }
    }
    emitState();
    log(`[cluster] Rotated persistent viewer key (epoch ${nextKeyEpoch}) for cluster ${clusterId}`);
    return { viewerKey: nextViewerKey, viewerKnockHash, viewerKeyPolicy, keyEpoch: nextKeyEpoch, shareUrl };
  }

  // --------------------------------------------------------------------------
  // Online Enrollment (Controller Side, Mandatory SAS Confirmation & Ack)
  // --------------------------------------------------------------------------

  function teardownInvitePeer(inv) {
    if (!inv) return;
    try { inv.channel?.destroy(); } catch {}
    try { inv.dc?.close(); } catch {}
    try { inv.pc?.close(); } catch {}
    inv.pc = null;
    inv.dc = null;
    inv.framer = null;
    inv.responder = null;
    inv.session = null;
    inv.channel = null;
    inv.remoteDescSet = false;
    inv.pendingCandidates = [];
    inv.resolveAck = null;
  }

  function cleanupInviteSession(enrollId) {
    const inv = activeInvites.get(enrollId);
    if (inv) {
      if (inv.expiryTimer) {
        clearTimeout(inv.expiryTimer);
        inv.expiryTimer = null;
      }
      teardownInvitePeer(inv);
      try { inv.ws?.close(1000, "Enrollment closed"); } catch {}
      inv.ws = null;
      activeInvites.delete(enrollId);
    }
    pendingApprovals.delete(enrollId);
    emitState();
  }

  function cancelEnrollmentInvite(enrollId) {
    const inv = activeInvites.get(enrollId);
    if (!inv) return false;
    try {
      if (inv.ws && inv.ws.readyState === 1) {
        inv.ws.send(JSON.stringify({ type: "enroll-burn" }));
      }
    } catch {}
    inv.status = "cancelled";
    cleanupInviteSession(enrollId);
    log(`[cluster] Cancelled enrollment invite ${enrollId}`);
    return true;
  }

  function collectActiveClusterNodes(record) {
    const revoked = new Set(record?.revocationList?.payload?.revokedNodeIds || []);
    const byId = new Map();
    for (const n of Object.values(record?.knownNodes || {})) {
      if (n && n.nodeId && !n.revoked && !revoked.has(n.nodeId)) {
        byId.set(n.nodeId, n);
      }
    }
    if (record?.clusterId === activeClusterId) {
      for (const n of liveNodes) {
        if (n && n.nodeId && !revoked.has(n.nodeId)) {
          byId.set(n.nodeId, { ...(byId.get(n.nodeId) || {}), ...n });
        }
      }
    }
    return Array.from(byId.values());
  }

  function pickAutoEnrollmentVariant(role, record) {
    if (!canRoleServeWeb(role)) {
      return "primary";
    }
    const policy = record?.routingPolicy || null;
    const rawActive = policy?.payload?.activeVariant;
    const activeSlot = rawActive === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    const webNodes = collectActiveClusterNodes(record).filter((n) =>
      canRoleServeWeb(n.role || "web")
    );
    const activeOccupied = webNodes.some(
      (n) => getEffectiveNodeVariant(n, policy) === activeSlot
    );
    return activeOccupied ? standbySlot : activeSlot;
  }

  function pickAutoEnrollmentLabel(role, record) {
    const nodes = collectActiveClusterNodes(record);
    const usedLabels = new Set(
      nodes.map((n) => String(n.label || "").trim().toLowerCase()).filter(Boolean)
    );
    const prefix = role === "worker" ? "worker" : role === "db" ? "db" : "node";
    const sameKindCount = nodes.filter((n) => {
      const r = n.role || "web";
      if (role === "worker") return r === "worker";
      if (role === "db") return r === "db";
      return canRoleServeWeb(r);
    }).length;
    let idx = Math.max(1, sameKindCount + 1);
    while (usedLabels.has(`${prefix}-${idx}`) && idx < 999) {
      idx += 1;
    }
    return `${prefix}-${idx}`;
  }

  async function startEnrollmentInvite({
    clusterId = activeClusterId,
    role = "web",
    variant = undefined,
    label = undefined,
    ttlMs = DEFAULT_ENROLL_TTL_MS,
    validDays = DEFAULT_MEMBER_CERT_DAYS,
  } = {}) {
    if (!VALID_NODE_ROLES.includes(role)) {
      throw new Error("Invalid enrollment role");
    }
    if (variant !== undefined && variant !== null && variant !== "" && !VALID_VARIANTS.includes(variant)) {
      throw new Error("Invalid enrollment variant");
    }
    const boundedTtl = Number.isFinite(ttlMs) && ttlMs >= 10_000 && ttlMs <= 900_000
      ? Math.floor(ttlMs)
      : DEFAULT_ENROLL_TTL_MS;
    const boundedDays = Number.isFinite(validDays) && validDays >= 1 && validDays <= 365
      ? Math.floor(validDays)
      : DEFAULT_MEMBER_CERT_DAYS;

    const { record, rootPubBytes, rootSecBytes } = await requireControllerRecord(clusterId);
    const freshRec = await ensureControllerCryptoState(record);
    const resolvedVariant =
      variant !== undefined && variant !== null && variant !== ""
        ? variant
        : pickAutoEnrollmentVariant(role, freshRec);
    const autoLabel = pickAutoEnrollmentLabel(role, freshRec);
    const cleanLabel = validateLabelOrFallback(label, autoLabel);
    const { enrollSecret, enrollId } = generateEnrollmentSecret();
    const enrollKnockHash = computeEnrollKnockHash(enrollSecret);
    const enrollOpenProof = signEnrollOpenProof(rootSecBytes, rootPubBytes, {
      enrollId,
      enrollKnockHash,
      clusterId: freshRec.clusterId,
    });
    const joinUrl = buildEnrollmentUrl(resolvedIdeOrigin(), {
      enrollId,
      enrollSecret,
      clusterId: freshRec.clusterId,
      rootPubHash: freshRec.rootKeypair.rootPubHash,
      role,
      variant: resolvedVariant,
      label: cleanLabel,
    });
    const qrSvg = renderClusterQrSvg(joinUrl, {
      size: 184,
      doc: resolvedDoc(),
      ariaLabel: "Cluster node enrollment QR code",
    });

    const wsUrl = buildWsUrl(resolvedSignalUrl(), {
      enroll: enrollId,
      role: "controller",
      clusterId: freshRec.clusterId,
    });

    const inv = {
      enrollId,
      enrollSecret,
      clusterId: freshRec.clusterId,
      role,
      variant: resolvedVariant,
      label: cleanLabel,
      validDays: boundedDays,
      joinUrl,
      qrSvg,
      expiresAt: Date.now() + boundedTtl,
      status: "opening",
      ws: null,
      pc: null,
      dc: null,
      framer: null,
      responder: null,
      session: null,
      channel: null,
      iceServers: DEFAULT_ICE_SERVERS,
      remoteDescSet: false,
      pendingCandidates: [],
      expiryTimer: null,
      resolveAck: null,
      ackReceived: false,
    };
    activeInvites.set(enrollId, inv);

    return await new Promise((resolve, reject) => {
      let settled = false;
      const ws = new WsCtor(wsUrl);
      inv.ws = ws;

      const openTimeout = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanupInviteSession(enrollId);
        reject(new Error("Timed out opening enrollment invite"));
      }, connectTimeoutMs);

      const sendEnrollWs = (obj) => {
        if (!inv.ws || inv.ws.readyState !== 1) return false;
        try {
          inv.ws.send(JSON.stringify(obj));
          return true;
        } catch {
          return false;
        }
      };

      const startPeerHandshake = () => {
        if (inv.pc || inv.status !== "open") return;
        inv.status = "handshaking";
        inv.ackReceived = false;
        emitState();

        const pc = new PcCtor({ iceServers: inv.iceServers });
        inv.pc = pc;
        const dc = pc.createDataChannel("enroll", { ordered: true });
        dc.binaryType = "arraybuffer";
        inv.dc = dc;

        pc.onicecandidate = (ev) => {
          if (!ev || !ev.candidate || inv.pc !== pc) return;
          const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
          sendEnrollWs({ type: "signal", payload: { type: "candidate", candidate: cand } });
        };

        const responder = new PqcHandshakeResponder({
          mode: "enroll",
          clusterId: freshRec.clusterId,
          nodeSecretKeyBytes: base64UrlToBytes(freshRec.nodeIdentity.nodeSecretKeyB64),
          cert: freshRec.nodeCert,
          pskBytes: utf8Enc.encode(enrollSecret),
        });
        inv.responder = responder;

        const framer = attachEnrollmentFramer(
          dc,
          async (packet) => {
            try {
              if (packet.kind === "json") {
                if (inv.status !== "handshaking") {
                  throw new Error("Unexpected handshake frame after handshake phase");
                }
                const msg = packet.data;
                if (msg?.t === "pqc_hello") {
                  // HIGH-2: Enforce invite role & variant during PQC hello before even acking
                  if (msg.requestedRole !== inv.role) {
                    throw new Error("Joiner requestedRole does not match invite role");
                  }
                  const helloVariant = msg.requestedVariant || "primary";
                  if (helloVariant !== inv.variant) {
                    throw new Error("Joiner requestedVariant does not match invite variant");
                  }
                  const ack = responder.handleHello(msg);
                  await framer.sendJson(ack);
                  return;
                }
                if (msg?.t === "pqc_finish") {
                  const session = responder.handleFinish(msg);
                  inv.session = session;
                  inv.channel = session.channel;
                  return;
                }
                return;
              }

              if (packet.kind === "aead") {
                if (!inv.channel || !inv.session) {
                  throw new Error("Received encrypted enrollment payload before secure handshake completed");
                }
                const payload = inv.channel.decryptJson(packet.bytes);

                // Receive encrypted delivery acknowledgement from joiner
                if (inv.status === "approving") {
                  if (payload?.t === "enroll_ack" && payload.ok === true) {
                    inv.ackReceived = true;
                    inv.resolveAck?.();
                  }
                  return;
                }

                // HIGH-2: Strictly accept ONLY ONE enroll_csr during handshaking (blocks TOCTOU swap!)
                if (inv.status !== "handshaking") {
                  throw new Error("Duplicate or unexpected enrollment CSR rejected");
                }
                if (!payload || payload.t !== "enroll_csr") {
                  throw new Error("Unexpected enrollment payload type");
                }
                const pubBytes = base64UrlToBytes(payload.nodePubKeyB64);
                const derivedNodeId = deriveNodeId(pubBytes);
                if (
                  pubBytes.length !== ML_DSA_87_PUB_BYTES ||
                  derivedNodeId !== payload.nodeId ||
                  derivedNodeId !== inv.session.peerNodeId ||
                  payload.nodePubKeyB64 !== inv.session.enrollRequest?.nodePubKeyB64
                ) {
                  throw new Error("Joiner CSR key does not match authenticated handshake transcript");
                }

                // HIGH-2: Strictly bind CSR role & variant to invite AND handshake transcript
                const csrVariant = payload.requestedVariant || "primary";
                if (
                  payload.requestedRole !== inv.role ||
                  payload.requestedRole !== inv.session.enrollRequest?.requestedRole ||
                  csrVariant !== inv.variant
                ) {
                  throw new Error("Joiner CSR role or variant does not match signed enrollment invite");
                }

                // MANDATORY SECONDARY CONFIRMATION: NEVER auto-sign silently!
                inv.status = "awaiting_approval";
                const approvalEntry = {
                  enrollId,
                  clusterId: freshRec.clusterId,
                  sasCode: inv.session.sasCode,
                  nodeId: derivedNodeId,
                  nodePubKeyB64: payload.nodePubKeyB64,
                  requestedRole: inv.role,
                  requestedVariant: inv.variant,
                  requestedLabel: validateLabelOrFallback(payload.requestedLabel, inv.label),
                  expiresAt: inv.expiresAt,
                  receivedAt: Date.now(),
                };
                pendingApprovals.set(enrollId, approvalEntry);
                emitState();
                log(`[cluster] Node ${derivedNodeId} awaiting SAS approval (${approvalEntry.sasCode})`);
                try {
                  onEnrollmentApprovalRequest?.({ ...approvalEntry });
                } catch {}
              }
            } catch (err) {
              log(`[cluster] Enrollment handshake rejected (${err?.message || err})`);
              cancelEnrollmentInvite(enrollId);
            }
          },
          (err) => {
            log(`[cluster] Enrollment channel error (${err?.message || err})`);
            cancelEnrollmentInvite(enrollId);
          }
        );
        inv.framer = framer;
        dc.onclose = () => {
          if (inv.status === "approving") {
            inv.resolveAck?.();
          } else if (inv.status === "handshaking" || inv.status === "awaiting_approval") {
            log(`[cluster] Enrollment channel closed before decision (${enrollId})`);
            pendingApprovals.delete(enrollId);
            teardownInvitePeer(inv);
            if (inv.ws && inv.ws.readyState === 1) {
              inv.status = "open";
              emitState();
            } else {
              cleanupInviteSession(enrollId);
            }
          }
        };

        void (async () => {
          try {
            const offer = await pc.createOffer();
            if (inv.pc !== pc) return;
            await pc.setLocalDescription(offer);
            if (inv.pc !== pc) return;
            sendEnrollWs({
              type: "signal",
              payload: { type: "offer", sdp: pc.localDescription?.sdp || offer.sdp },
            });
          } catch (err) {
            log(`[cluster] Enrollment WebRTC offer failed (${err?.message || err})`);
            cancelEnrollmentInvite(enrollId);
          }
        })();
      };

      ws.onopen = () => {
        sendEnrollWs({
          type: "enroll-open",
          enrollKnockHash,
          ttlMs: boundedTtl,
          clusterId: freshRec.clusterId,
          rootPubKeyB64: enrollOpenProof.rootPubKeyB64,
          enrollOpenSigB64: enrollOpenProof.enrollOpenSigB64,
        });
      };

      ws.onmessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "enroll-ready") {
          clearTimeout(openTimeout);
          inv.status = "open";
          if (Number.isSafeInteger(msg.expiresAt) && msg.expiresAt > Date.now()) {
            inv.expiresAt = msg.expiresAt;
          }
          if (msg.iceServers) {
            inv.iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
          }
          const remainingMs = Math.max(1000, inv.expiresAt - Date.now());
          inv.expiryTimer = setTimeout(() => {
            if (activeInvites.has(enrollId)) {
              log(`[cluster] Enrollment invite ${enrollId} expired`);
              cleanupInviteSession(enrollId);
            }
          }, remainingMs);
          inv.expiryTimer.unref?.();

          emitState();
          if (!settled) {
            settled = true;
            resolve({
              enrollId,
              joinUrl,
              qrSvg,
              expiresAt: inv.expiresAt,
              cancel: () => cancelEnrollmentInvite(enrollId),
            });
          }
          return;
        }

        if (msg.type === "enroll-peer-joined") {
          startPeerHandshake();
          return;
        }

        // Reset peer state cleanly on enroll-peer-left so retrying joiner succeeds
        if (msg.type === "enroll-peer-left") {
          if (inv.status === "handshaking" || inv.status === "awaiting_approval") {
            log(`[cluster] Enrollment joiner disconnected (${enrollId}); resetting invite for retry`);
            pendingApprovals.delete(enrollId);
            teardownInvitePeer(inv);
            inv.status = "open";
            emitState();
          }
          return;
        }

        if (msg.type === "signal" && msg.payload && inv.pc) {
          try {
            const p = msg.payload;
            if (p.type === "answer" && typeof p.sdp === "string") {
              await inv.pc.setRemoteDescription({ type: "answer", sdp: p.sdp });
              inv.remoteDescSet = true;
              const queued = inv.pendingCandidates.splice(0);
              for (const cand of queued) {
                await inv.pc.addIceCandidate(cand).catch(() => {});
              }
            } else if (p.type === "candidate" && p.candidate) {
              if (!inv.remoteDescSet) {
                if (inv.pendingCandidates.length < 128) inv.pendingCandidates.push(p.candidate);
              } else {
                await inv.pc.addIceCandidate(p.candidate).catch(() => {});
              }
            }
          } catch (err) {
            log(`[cluster] Enrollment signal error (${err?.message || err})`);
          }
          return;
        }

        if (msg.type === "error") {
          const errMsg = String(msg.message || msg.code || "Enrollment signaling error");
          if (!settled) {
            clearTimeout(openTimeout);
            settled = true;
            cleanupInviteSession(enrollId);
            reject(new Error(errMsg));
          } else {
            log(`[cluster] Enrollment error (${errMsg})`);
            if (inv.status === "open") {
              cleanupInviteSession(enrollId);
            }
          }
        }
      };

      // Clean up dead invite when signaling WS errors/closes after enroll-ready
      ws.onerror = () => {
        if (!settled) {
          clearTimeout(openTimeout);
          settled = true;
          cleanupInviteSession(enrollId);
          reject(new Error("Failed to open enrollment signaling socket"));
        } else if (inv.status === "open") {
          log(`[cluster] Enrollment signaling error on open invite (${enrollId})`);
          cleanupInviteSession(enrollId);
        }
      };

      ws.onclose = () => {
        if (!settled) {
          clearTimeout(openTimeout);
          settled = true;
          cleanupInviteSession(enrollId);
          reject(new Error("Enrollment signaling socket closed before ready"));
        } else if (inv.status === "open") {
          log(`[cluster] Enrollment signaling closed for invite (${enrollId})`);
          cleanupInviteSession(enrollId);
        }
      };
    });
  }

  async function approvePendingEnrollment(enrollId, overrides = {}) {
    const approval = pendingApprovals.get(enrollId);
    const inv = activeInvites.get(enrollId);
    if (!approval || !inv || !inv.channel || !inv.framer || inv.status !== "awaiting_approval") {
      throw new Error("No pending enrollment approval found for this invite");
    }
    inv.status = "approving";
    pendingApprovals.delete(enrollId);

    const { record, rootPubBytes, rootSecBytes } = await requireControllerRecord(approval.clusterId);
    const freshRec = await ensureControllerCryptoState(record);

    // HIGH-2: Default strictly to controller's invite role & variant (never untrusted CSR fields)
    const finalRole = VALID_NODE_ROLES.includes(overrides.role) ? overrides.role : inv.role;
    const finalVariant = VALID_VARIANTS.includes(overrides.variant) ? overrides.variant : inv.variant;
    const finalLabel = validateLabelOrFallback(overrides.label, approval.requestedLabel || inv.label);
    const now = Date.now();
    const validDays = Number.isFinite(overrides.validDays) && overrides.validDays >= 1
      ? Math.floor(overrides.validDays)
      : inv.validDays || DEFAULT_MEMBER_CERT_DAYS;

    const webAllowed = canRoleServeWeb(finalRole);
    const cert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId: freshRec.clusterId,
      nodePubKeyBytes: base64UrlToBytes(approval.nodePubKeyB64),
      label: finalLabel,
      role: finalRole,
      variant: finalVariant,
      allowedPorts: defaultAllowedPortsForRole(finalRole),
      issuedAt: now,
      notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
      expiresAt: now + validDays * 24 * 60 * 60 * 1000,
      revocationEpoch: freshRec.revocationList?.payload?.epoch || 1,
    });

    await vault.updateCluster(freshRec.clusterId, (cur) => ({
      ...cur,
      knownNodes: {
        ...(cur.knownNodes || {}),
        [approval.nodeId]: {
          nodeId: approval.nodeId,
          label: finalLabel,
          role: finalRole,
          variant: finalVariant,
          expiresAt: cert.payload.expiresAt,
        },
      },
    }));
    cachedClusters = await vault.listClusters();

    // Prepare delivery ack promise BEFORE sending enroll_cert
    const ackPromise = new Promise((resolve) => {
      if (inv.ackReceived) {
        resolve(true);
        return;
      }
      let settled = false;
      const done = (acked) => {
        if (settled) return;
        settled = true;
        clearTimeout(fallbackTimer);
        inv.resolveAck = null;
        resolve(acked);
      };
      inv.resolveAck = () => done(true);
      const fallbackTimer = setTimeout(() => done(false), enrollAckTimeoutMs);
      fallbackTimer.unref?.();
    });

    // HIGH-1: Only pass viewerKey and viewerKeyPolicy to web/control roles (NEVER db/worker!)
    const encPayload = inv.channel.encryptJson({
      t: "enroll_cert",
      cert,
      viewerKey: webAllowed ? freshRec.viewerKey : null,
      viewerKeyPolicy: webAllowed ? freshRec.viewerKeyPolicy : null,
      routingPolicy: freshRec.routingPolicy,
      revocationList: freshRec.revocationList,
      clusterName: freshRec.name,
    });
    await inv.framer.sendAead(encPayload);

    // Wait for joiner's encrypted enroll_ack AND DataChannel drain before burn & teardown
    await ackPromise;
    await waitForDcDrain(inv.dc, 1000);

    try {
      if (inv.ws && inv.ws.readyState === 1) {
        inv.ws.send(JSON.stringify({ type: "enroll-burn" }));
      }
    } catch {}

    inv.status = "approved";
    log(`[cluster] Approved node ${approval.nodeId} (${finalLabel})`);
    cleanupInviteSession(enrollId);

    return {
      enrollId,
      nodeId: approval.nodeId,
      cert,
      sasCode: approval.sasCode,
      acked: inv.ackReceived,
    };
  }

  async function rejectPendingEnrollment(enrollId, reason = "Rejected by cluster controller") {
    const approval = pendingApprovals.get(enrollId);
    const inv = activeInvites.get(enrollId);
    if (!approval || !inv) {
      return false;
    }
    inv.status = "rejecting";
    pendingApprovals.delete(enrollId);

    try {
      if (inv.channel && inv.framer && inv.dc && inv.dc.readyState === "open") {
        const encPayload = inv.channel.encryptJson({
          t: "enroll_rejected",
          reason: String(reason || "Rejected by cluster controller"),
        });
        await inv.framer.sendAead(encPayload);
        await waitForDcDrain(inv.dc, 500);
      }
    } catch {}

    try {
      if (inv.ws && inv.ws.readyState === 1) {
        inv.ws.send(JSON.stringify({ type: "enroll-burn" }));
      }
    } catch {}

    inv.status = "rejected";
    log(`[cluster] Rejected enrollment for node ${approval.nodeId}`);
    cleanupInviteSession(enrollId);
    return true;
  }

  // --------------------------------------------------------------------------
  // Online Enrollment (Joiner Side, PQC + PSK + #rpk= Pin + SAS + Ack)
  // --------------------------------------------------------------------------

  async function joinViaEnrollmentUrl(
    locationLike,
    {
      onSasReady = null,
      onStatus = null,
      autoConnect = true,
      timeoutMs = DEFAULT_ENROLL_TTL_MS,
    } = {}
  ) {
    const parsed = parseEnrollmentLocation(locationLike);
    if (!parsed) {
      throw new Error("URL does not contain an enrollment join link");
    }
    if (!parsed.ok) {
      throw new Error(parsed.error || "Invalid enrollment link");
    }

    const { enrollId, enrollSecret, clusterId, rootPubHash, role, variant, label } = parsed;
    const cleanLabel = validateLabelOrFallback(label, `${role}-${variant}`);
    const enrollKnockToken = computeEnrollKnockToken(enrollSecret);

    try {
      if (
        typeof window !== "undefined" &&
        locationLike === window.location &&
        window.history &&
        typeof window.history.replaceState === "function"
      ) {
        const cleanUrl = new URL(window.location.href);
        cleanUrl.searchParams.delete("join");
        cleanUrl.searchParams.delete("role");
        cleanUrl.searchParams.delete("variant");
        cleanUrl.searchParams.delete("label");
        cleanUrl.hash = "";
        window.history.replaceState(null, "", cleanUrl.pathname + cleanUrl.search);
      }
    } catch {}

    const emitJoinStatus = (stage, detail = "") => {
      try {
        onStatus?.({ stage, detail, clusterId, enrollId, role, variant, label: cleanLabel });
      } catch {}
    };

    emitJoinStatus("generating_keys", "Generating node key");
    const nodeIdentity = generateNodeIdentity(Date.now());
    const nodePubBytes = base64UrlToBytes(nodeIdentity.nodePubKeyB64);
    const nodeSecBytes = base64UrlToBytes(nodeIdentity.nodeSecretKeyB64);

    const wsUrl = buildWsUrl(resolvedSignalUrl(), {
      enroll: enrollId,
      role: "joiner",
      clusterId,
    });

    emitJoinStatus("connecting", "Connecting to enrollment signaling");

    const enrollResult = await new Promise((resolve, reject) => {
      let settled = false;
      let ws = null;
      let pc = null;
      let dc = null;
      let session = null;
      let remoteDescSet = false;
      const pendingCandidates = [];
      let overallTimer = null;

      const teardown = () => {
        if (overallTimer) {
          clearTimeout(overallTimer);
          overallTimer = null;
        }
        try { session?.channel?.destroy(); } catch {}
        try { dc?.close(); } catch {}
        try { pc?.close(); } catch {}
        try { ws?.close(1000, "Enrollment finished"); } catch {}
      };

      const fail = (err) => {
        if (settled) return;
        settled = true;
        teardown();
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const succeed = (val) => {
        if (settled) return;
        settled = true;
        teardown();
        resolve(val);
      };

      overallTimer = setTimeout(() => {
        fail(new Error("Enrollment timed out waiting for Control Plane approval"));
      }, timeoutMs);
      overallTimer.unref?.();

      const sendEnrollWs = (obj) => {
        if (!ws || ws.readyState !== 1) return false;
        try {
          ws.send(JSON.stringify(obj));
          return true;
        } catch {
          return false;
        }
      };

      const initiator = new PqcHandshakeInitiator({
        mode: "enroll",
        clusterId,
        nodeSecretKeyBytes: nodeSecBytes,
        nodePubKeyBytes: nodePubBytes,
        pskBytes: utf8Enc.encode(enrollSecret),
        expectedRootPubHash: rootPubHash,
        requestedRole: role,
        requestedVariant: variant,
        requestedLabel: cleanLabel,
      });

      const attachDataChannel = (channel) => {
        if (dc) return;
        dc = channel;
        dc.binaryType = "arraybuffer";

        const framer = attachEnrollmentFramer(
          dc,
          async (packet) => {
            try {
              if (packet.kind === "json") {
                const msg = packet.data;
                if (msg?.t === "pqc_hello_ack") {
                  const res = initiator.handleHelloAck(msg);
                  session = res.session;
                  await framer.sendJson(res.message);

                  emitJoinStatus("awaiting_approval", "Verify SAS code on Control Plane tab");
                  try {
                    onSasReady?.(session.sasCode, {
                      sasCode: session.sasCode,
                      clusterId,
                      nodeId: nodeIdentity.nodeId,
                      role,
                      variant,
                      label: cleanLabel,
                    });
                  } catch {}

                  const encCsr = session.channel.encryptJson({
                    t: "enroll_csr",
                    nodePubKeyB64: nodeIdentity.nodePubKeyB64,
                    nodeId: nodeIdentity.nodeId,
                    requestedRole: role,
                    requestedVariant: variant,
                    requestedLabel: cleanLabel,
                  });
                  await framer.sendAead(encCsr);
                }
                return;
              }

              if (packet.kind === "aead") {
                if (!session?.channel) {
                  throw new Error("Received encrypted payload before handshake established");
                }
                const reply = session.channel.decryptJson(packet.bytes);
                if (reply?.t === "enroll_rejected") {
                  fail(new Error(reply.reason || "Enrollment rejected by cluster controller"));
                  return;
                }
                if (reply?.t === "enroll_cert") {
                  const certCheck = verifyNodeCertificate(reply.cert, {
                    expectedClusterId: clusterId,
                    expectedRootPubHash: rootPubHash,
                    now: Date.now(),
                  });
                  if (!certCheck.ok) {
                    throw new Error(`Signed certificate rejected (${certCheck.error})`);
                  }
                  if (
                    certCheck.payload.nodeId !== nodeIdentity.nodeId ||
                    certCheck.payload.nodePubKeyB64 !== nodeIdentity.nodePubKeyB64
                  ) {
                    throw new Error("Signed certificate does not match local node identity");
                  }
                  const certNeedsViewerKey = canRoleServeWeb(certCheck.payload.role);
                  if (certNeedsViewerKey) {
                    if (typeof reply.viewerKey !== "string" || reply.viewerKey.length < 16) {
                      throw new Error("Cluster enrollment response missing valid viewerKey");
                    }
                  }
                  if (reply.routingPolicy) {
                    const polCheck = verifyRoutingPolicy(reply.routingPolicy, {
                      expectedClusterId: clusterId,
                    });
                    if (!polCheck.ok) {
                      throw new Error(`Cluster routing policy rejected (${polCheck.error})`);
                    }
                  }
                  if (reply.revocationList) {
                    const revCheck = verifyRevocationList(reply.revocationList, {
                      expectedClusterId: clusterId,
                    });
                    if (!revCheck.ok) {
                      throw new Error(`Cluster revocation list rejected (${revCheck.error})`);
                    }
                  }
                  if (reply.viewerKeyPolicy) {
                    const vkCheck = verifyViewerKeyPolicy(reply.viewerKeyPolicy, {
                      expectedClusterId: clusterId,
                    });
                    if (!vkCheck.ok) {
                      throw new Error(`Cluster viewer key policy rejected (${vkCheck.error})`);
                    }
                  }

                  // Acknowledge delivery over encrypted PqcAeadChannel before tearing down.
                  // Detach error/close handlers first so remote pc.close() after receiving enroll_ack
                  // cannot trigger Chrome's SCTP User-Initiated Abort RTCErrorEvent mid-drain.
                  dc.onerror = null;
                  dc.onclose = null;
                  try {
                    const encAck = session.channel.encryptJson({ t: "enroll_ack", ok: true });
                    await framer.sendAead(encAck);
                    await waitForDcDrain(dc, 500);
                  } catch {}

                  succeed({
                    cert: reply.cert,
                    viewerKey: certNeedsViewerKey ? reply.viewerKey : null,
                    viewerKeyPolicy: certNeedsViewerKey ? (reply.viewerKeyPolicy || null) : null,
                    routingPolicy: reply.routingPolicy || null,
                    revocationList: reply.revocationList || null,
                    clusterName: reply.clusterName || `Cluster ${clusterId.slice(0, 8)}`,
                    sasCode: session.sasCode,
                  });
                }
              }
            } catch (err) {
              fail(err);
            }
          },
          (err) => fail(err)
        );

        const sendHello = () => {
          emitJoinStatus("handshaking", "Securing connection");
          const hello = initiator.createHello();
          framer.sendJson(hello).catch(fail);
        };

        if (dc.readyState === "open") sendHello();
        else dc.onopen = sendHello;
        dc.onclose = () => {
          if (!settled) fail(new Error("Enrollment channel closed before certificate received"));
        };
        dc.onerror = () => {
          if (!settled) fail(new Error("Enrollment DataChannel error"));
        };
      };

      ws = new WsCtor(wsUrl);
      ws.onopen = () => {
        sendEnrollWs({
          type: "enroll-join",
          enrollKnockToken,
          clusterId,
        });
      };

      ws.onmessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "enroll-joined") {
          emitJoinStatus("webrtc", "Negotiating direct peer connection");
          const iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
          pc = new PcCtor({ iceServers });
          pc.onicecandidate = (e) => {
            if (!e || !e.candidate) return;
            const cand = typeof e.candidate.toJSON === "function" ? e.candidate.toJSON() : e.candidate;
            sendEnrollWs({ type: "signal", payload: { type: "candidate", candidate: cand } });
          };
          pc.ondatachannel = (e) => {
            const ch = e?.channel;
            if (ch && ch.label === "enroll") {
              attachDataChannel(ch);
            }
          };
          return;
        }

        if (msg.type === "signal" && msg.payload && pc) {
          try {
            const p = msg.payload;
            if (p.type === "offer" && typeof p.sdp === "string") {
              await pc.setRemoteDescription({ type: "offer", sdp: p.sdp });
              remoteDescSet = true;
              const queued = pendingCandidates.splice(0);
              for (const cand of queued) {
                await pc.addIceCandidate(cand).catch(() => {});
              }
              const answer = await pc.createAnswer();
              await pc.setLocalDescription(answer);
              sendEnrollWs({
                type: "signal",
                payload: { type: "answer", sdp: pc.localDescription?.sdp || answer.sdp },
              });
            } else if (p.type === "candidate" && p.candidate) {
              if (!remoteDescSet) {
                if (pendingCandidates.length < 128) pendingCandidates.push(p.candidate);
              } else {
                await pc.addIceCandidate(p.candidate).catch(() => {});
              }
            }
          } catch (err) {
            fail(err);
          }
          return;
        }

        if (msg.type === "error") {
          if (!settled && !session) {
            fail(new Error(String(msg.message || msg.code || "Enrollment rejected by signaling")));
          }
        }
      };

      // Guard ws.onerror once PQC session is up so signaling blips never kill enrollment
      ws.onerror = () => {
        if (settled || session) return;
        fail(new Error("Failed to connect to enrollment signaling"));
      };
      ws.onclose = () => {
        if (!settled && !session) {
          fail(new Error("Enrollment invite closed or expired before handshake completed"));
        }
      };
    });

    const now = Date.now();
    const record = {
      clusterId,
      name: validateLabelOrFallback(enrollResult.clusterName, `Cluster ${clusterId.slice(0, 8)}`),
      isController: false,
      rootKeypair: null,
      rootPubHash: enrollResult.cert?.payload?.rootPubKeyB64
        ? sha512Hex(base64UrlToBytes(enrollResult.cert.payload.rootPubKeyB64))
        : "",
      viewerKey: enrollResult.viewerKey,
      viewerKeyEpoch: enrollResult.viewerKeyPolicy?.payload?.keyEpoch || (enrollResult.viewerKey ? 1 : 0),
      viewerKeyPolicy: enrollResult.viewerKeyPolicy,
      nodeIdentity: {
        nodeId: nodeIdentity.nodeId,
        nodePubKeyB64: nodeIdentity.nodePubKeyB64,
        nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
      },
      nodeCert: enrollResult.cert,
      routingPolicy: enrollResult.routingPolicy,
      revocationList: enrollResult.revocationList,
      knownNodes: {
        [nodeIdentity.nodeId]: {
          nodeId: nodeIdentity.nodeId,
          label: enrollResult.cert.payload.label,
          role: enrollResult.cert.payload.role,
          variant: enrollResult.cert.payload.variant,
          expiresAt: enrollResult.cert.payload.expiresAt,
        },
      },
      createdAt: now,
      updatedAt: now,
    };

    await vault.saveCluster(record);
    await vault.setActiveClusterId(clusterId);
    activeClusterId = clusterId;
    await refreshCacheFromStore();
    emitJoinStatus("approved", "Certificate verified and saved to vault");
    log(`[cluster] Joined cluster ${clusterId} as ${enrollResult.cert.payload.label} (${enrollResult.cert.payload.role})`);

    if (autoConnect) {
      const shouldServeWeb = canRoleServeWeb(enrollResult.cert.payload.role);
      emitJoinStatus("connecting_cluster", "Connecting to live cluster");
      await connectCluster(clusterId, { serveWeb: shouldServeWeb });
    }

    emitJoinStatus("connected", "Connected to cluster");
    return {
      clusterId,
      nodeId: nodeIdentity.nodeId,
      cert: enrollResult.cert,
      sasCode: enrollResult.sasCode,
    };
  }

  // --------------------------------------------------------------------------
  // Pure Offline Manual CSR / Signed Cert Fallback (Zero Signaling)
  // --------------------------------------------------------------------------

  async function generateManualCsr({ role = "web", variant = undefined, label = undefined } = {}) {
    if (!VALID_NODE_ROLES.includes(role)) {
      throw new Error("Invalid CSR role");
    }
    const resolvedVariant =
      variant !== undefined && variant !== null && variant !== ""
        ? variant
        : canRoleServeWeb(role)
          ? "green"
          : "primary";
    if (!VALID_VARIANTS.includes(resolvedVariant)) {
      throw new Error("Invalid CSR variant");
    }
    const defaultLabel = role === "worker" ? "worker-1" : role === "db" ? "db-1" : "node-2";
    const cleanLabel = validateLabelOrFallback(label, defaultLabel);
    const now = Date.now();
    const nodeIdentity = generateNodeIdentity(now);

    await vault.savePendingCsr({
      nodeIdentity: {
        nodeId: nodeIdentity.nodeId,
        nodePubKeyB64: nodeIdentity.nodePubKeyB64,
        nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
      },
      requestedRole: role,
      requestedVariant: resolvedVariant,
      requestedLabel: cleanLabel,
      createdAt: now,
    });

    const csr = {
      format: MANUAL_CSR_FORMAT,
      nodeId: nodeIdentity.nodeId,
      nodePubKeyB64: nodeIdentity.nodePubKeyB64,
      requestedRole: role,
      requestedVariant: resolvedVariant,
      requestedLabel: cleanLabel,
      createdAt: now,
    };
    log(`[cluster] Generated offline CSR for node ${nodeIdentity.nodeId}`);
    return {
      nodeId: nodeIdentity.nodeId,
      csr,
      csrJson: JSON.stringify(csr, null, 2),
    };
  }

  async function signManualCsr(
    clusterId = activeClusterId,
    csrJson = "",
    { role = null, variant = null, label = null, validDays = DEFAULT_MEMBER_CERT_DAYS } = {}
  ) {
    const { record, rootPubBytes, rootSecBytes } = await requireControllerRecord(clusterId);
    const freshRec = await ensureControllerCryptoState(record);
    const csr = typeof csrJson === "string" ? JSON.parse(csrJson) : csrJson;
    if (!csr || typeof csr !== "object" || csr.format !== MANUAL_CSR_FORMAT) {
      throw new Error("Unsupported or malformed CSR payload");
    }
    if (typeof csr.nodePubKeyB64 !== "string" || typeof csr.nodeId !== "string") {
      throw new Error("CSR missing nodeId or nodePubKeyB64");
    }
    const pubBytes = base64UrlToBytes(csr.nodePubKeyB64);
    if (pubBytes.length !== ML_DSA_87_PUB_BYTES) {
      throw new Error("Invalid public key length in CSR");
    }
    if (deriveNodeId(pubBytes) !== csr.nodeId) {
      throw new Error("CSR nodeId does not match nodePubKeyB64");
    }

    // HIGH-2: Never sign role "control" from untrusted CSR JSON without explicit controller override
    let finalRole;
    if (role !== null && role !== undefined && role !== "") {
      if (!VALID_NODE_ROLES.includes(role)) {
        throw new Error("Invalid role override for CSR signing");
      }
      finalRole = role;
    } else {
      if (csr.requestedRole === "control") {
        throw new Error("Cannot sign control role from untrusted CSR without explicit controller override");
      }
      if (!VALID_NODE_ROLES.includes(csr.requestedRole)) {
        throw new Error("Invalid role for CSR signing");
      }
      finalRole = csr.requestedRole;
    }

    const finalVariant = VALID_VARIANTS.includes(variant)
      ? variant
      : !canRoleServeWeb(finalRole)
        ? "primary"
        : VALID_VARIANTS.includes(csr.requestedVariant)
          ? csr.requestedVariant
          : pickAutoEnrollmentVariant(finalRole, freshRec);
    const finalLabel = validateLabelOrFallback(label || csr.requestedLabel, pickAutoEnrollmentLabel(finalRole, freshRec));
    const boundedDays = Number.isFinite(validDays) && validDays >= 1 && validDays <= 365
      ? Math.floor(validDays)
      : DEFAULT_MEMBER_CERT_DAYS;

    const now = Date.now();
    const webAllowed = canRoleServeWeb(finalRole);
    const cert = signNodeCertificate(rootSecBytes, rootPubBytes, {
      clusterId: freshRec.clusterId,
      nodePubKeyBytes: pubBytes,
      label: finalLabel,
      role: finalRole,
      variant: finalVariant,
      allowedPorts: defaultAllowedPortsForRole(finalRole),
      issuedAt: now,
      notBefore: now - CERT_NOT_BEFORE_BACKDATE_MS,
      expiresAt: now + boundedDays * 24 * 60 * 60 * 1000,
      revocationEpoch: freshRec.revocationList?.payload?.epoch || 1,
    });

    await vault.updateCluster(freshRec.clusterId, (cur) => ({
      ...cur,
      knownNodes: {
        ...(cur.knownNodes || {}),
        [csr.nodeId]: {
          nodeId: csr.nodeId,
          label: finalLabel,
          role: finalRole,
          variant: finalVariant,
          expiresAt: cert.payload.expiresAt,
        },
      },
    }));
    cachedClusters = await vault.listClusters();
    emitState();

    // HIGH-1: Only include viewerKey & viewerKeyPolicy for web/control roles
    const bundle = {
      format: MANUAL_CERT_BUNDLE_FORMAT,
      clusterName: freshRec.name,
      rootPubHash: freshRec.rootKeypair.rootPubHash,
      cert,
      viewerKey: webAllowed ? freshRec.viewerKey : null,
      viewerKeyPolicy: webAllowed ? freshRec.viewerKeyPolicy : null,
      routingPolicy: freshRec.routingPolicy,
      revocationList: freshRec.revocationList,
    };
    log(`[cluster] Signed offline certificate for node ${csr.nodeId} (${finalLabel})`);
    return {
      cert,
      bundle,
      certBundleJson: JSON.stringify(bundle, null, 2),
    };
  }

  async function importManualCert(certBundleJson, { autoConnect = false } = {}) {
    const bundle = typeof certBundleJson === "string" ? JSON.parse(certBundleJson) : certBundleJson;
    if (!bundle || typeof bundle !== "object" || bundle.format !== MANUAL_CERT_BUNDLE_FORMAT) {
      throw new Error("Unsupported or malformed signed certificate bundle");
    }
    const cert = bundle.cert;
    if (!cert || !cert.payload || typeof cert.payload.clusterId !== "string" || typeof cert.payload.nodeId !== "string") {
      throw new Error("Certificate bundle missing valid node certificate");
    }
    const clusterId = cert.payload.clusterId;
    const nodeId = cert.payload.nodeId;

    let localIdentity = null;
    const pending = await vault.getPendingCsr(nodeId);
    if (pending?.nodeIdentity) {
      localIdentity = pending.nodeIdentity;
    } else {
      const existingCluster = await vault.getCluster(clusterId, { nodeId });
      if (existingCluster?.nodeIdentity?.nodeId === nodeId) {
        localIdentity = existingCluster.nodeIdentity;
      }
    }
    if (!localIdentity) {
      throw new Error("No matching local pending node key found for this certificate");
    }
    if (localIdentity.nodePubKeyB64 !== cert.payload.nodePubKeyB64) {
      throw new Error("Certificate public key does not match local pending node identity");
    }

    const certCheck = verifyNodeCertificate(cert, {
      expectedClusterId: clusterId,
      expectedRootPubHash: typeof bundle.rootPubHash === "string" ? bundle.rootPubHash : null,
      now: Date.now(),
    });
    if (!certCheck.ok) {
      throw new Error(`Certificate verification failed (${certCheck.error})`);
    }
    const webAllowed = canRoleServeWeb(certCheck.payload.role);
    if (webAllowed && (typeof bundle.viewerKey !== "string" || bundle.viewerKey.length < 16)) {
      throw new Error("Certificate bundle missing valid viewerKey");
    }
    if (bundle.routingPolicy) {
      const polCheck = verifyRoutingPolicy(bundle.routingPolicy, { expectedClusterId: clusterId });
      if (!polCheck.ok) {
        throw new Error(`Certificate bundle routing policy invalid (${polCheck.error})`);
      }
    }
    if (bundle.revocationList) {
      const revCheck = verifyRevocationList(bundle.revocationList, { expectedClusterId: clusterId });
      if (!revCheck.ok) {
        throw new Error(`Certificate bundle revocation list invalid (${revCheck.error})`);
      }
    }
    if (bundle.viewerKeyPolicy) {
      const vkCheck = verifyViewerKeyPolicy(bundle.viewerKeyPolicy, { expectedClusterId: clusterId });
      if (!vkCheck.ok) {
        throw new Error(`Certificate bundle viewer key policy invalid (${vkCheck.error})`);
      }
    }

    const now = Date.now();
    const record = {
      clusterId,
      name: validateLabelOrFallback(bundle.clusterName, `Cluster ${clusterId.slice(0, 8)}`),
      isController: false,
      rootKeypair: null,
      rootPubHash: cert?.payload?.rootPubKeyB64
        ? sha512Hex(base64UrlToBytes(cert.payload.rootPubKeyB64))
        : "",
      viewerKey: webAllowed ? bundle.viewerKey : null,
      viewerKeyEpoch: webAllowed ? (bundle.viewerKeyPolicy?.payload?.keyEpoch || 1) : 0,
      viewerKeyPolicy: webAllowed ? (bundle.viewerKeyPolicy || null) : null,
      nodeIdentity: {
        nodeId: localIdentity.nodeId,
        nodePubKeyB64: localIdentity.nodePubKeyB64,
        nodeSecretKeyB64: localIdentity.nodeSecretKeyB64,
      },
      nodeCert: cert,
      routingPolicy: bundle.routingPolicy || null,
      revocationList: bundle.revocationList || null,
      knownNodes: {
        [nodeId]: {
          nodeId,
          label: cert.payload.label,
          role: cert.payload.role,
          variant: cert.payload.variant,
          expiresAt: cert.payload.expiresAt,
        },
      },
      createdAt: now,
      updatedAt: now,
    };

    await vault.saveCluster(record);
    await vault.deletePendingCsr(nodeId);
    await vault.setActiveClusterId(clusterId);
    activeClusterId = clusterId;
    await refreshCacheFromStore();
    log(`[cluster] Imported signed certificate for node ${nodeId} into cluster ${clusterId}`);

    if (autoConnect) {
      await connectCluster(clusterId, { serveWeb: webAllowed });
    }
    return { clusterId, nodeId, cert };
  }

  function destroy() {
    disconnectCluster();
    destroyCodeSyncEngine();
    clusterMesh = null;
    clusterMeshScopeKey = "";
    for (const eid of Array.from(activeInvites.keys())) {
      cancelEnrollmentInvite(eid);
    }
    activeInvites.clear();
    pendingApprovals.clear();
    desiredSlotEnvByCluster.clear();
    controllerRebaseEpochByCluster.clear();
    persistedTagSyncByCluster.clear();
  }

  return {
    init,
    getState,
    setVm,
    notifyGuestBeamRestarted,
    notifyCodeSyncVmReady,
    setLocalPgProvider,
    setCodeSyncVmAdapter,
    syncTagFrom,
    notifyLocalCodeChange,
    flushLocalCodeSync,
    getTagCodeState,
    getTagReleaseStatus,
    retryTagCodeSync,
    stageSlotEnv,
    applySlotEnv,
    updateSlotEnv,
    selectCluster,
    createCluster,
    promoteClusterToPermanent,
    isEphemeralCluster,
    connectCluster,
    disconnectCluster,
    stopSharing,
    resumeSignaling,
    setApprovalMode,
    admitPeer,
    denyPeer,
    admitAllPending,
    kickPeer,
    getActivePeers,
    getPendingPeers,
    acquireFirstAvailableNodeLock,
    releaseNodeLock: releaseActiveNodeLock,
    joinLocalClusterAsMember,
    deleteCluster,
    exportClusterBackup,
    importClusterBackup,
    unlockEncryptedVault,
    resetEncryptedVault,
    lockEncryptedVault,
    hasEncryptedVault,
    getVaultStatus,
    setBlueGreen,
    setAbWeights,
    setManualPin,
    setSticky,
    assignNodeSlot,
    triggerRerouteViewers,
    revokeNode,
    toggleDrain,
    rotateViewerKey,
    startEnrollmentInvite,
    approvePendingEnrollment,
    rejectPendingEnrollment,
    cancelEnrollmentInvite,
    joinViaEnrollmentUrl,
    generateManualCsr,
    signManualCsr,
    importManualCert,
    getClusterShareUrl,
    destroy,
  };
}
