// Deterministic cluster traffic router shared by browser and Signal Worker.
// Accepts explicit per-call-site defaults so mechanical extraction preserves
// 100% existing behavior until Wave 2B reconciles drifts in separate commits.
import {
  utf8Enc,
  isPlainObject,
  isValidTag,
  isValidActiveVariantOrTag,
  bytesToHex,
} from "./jcs_and_ids.js";

export function getEffectiveNodeVariant(node, policy) {
  const p = isPlainObject(policy?.payload) ? policy.payload : policy;
  const slots = isPlainObject(p?.nodeSlots) ? p.nodeSlots : null;
  const nodeId = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slots && nodeId && Object.prototype.hasOwnProperty.call(slots, nodeId)) {
    const slot = slots[nodeId];
    if (isValidTag(slot)) return slot;
  }
  return typeof node?.variant === "string" && isValidActiveVariantOrTag(node.variant)
    ? node.variant
    : "primary";
}

export function createRouteSelector({ sha512, sha512Hex, randomBytes = null, defaults = {} }) {
  const defaultMaxViewersPerNode =
    defaults.defaultMaxViewersPerNode !== undefined ? defaults.defaultMaxViewersPerNode : null;
  const fallbackToDefaultCap = Boolean(defaults.fallbackToDefaultCap);
  const nonStickyBucketMode = defaults.nonStickyBucketMode || "sha512-ephemeral";

  function generateEphemeralSeedHex() {
    if (typeof randomBytes === "function") {
      return bytesToHex(randomBytes(16));
    }
    if (typeof globalThis.crypto?.getRandomValues === "function") {
      const buf = new Uint8Array(16);
      globalThis.crypto.getRandomValues(buf);
      return bytesToHex(buf);
    }
    return sha512Hex(`${Date.now()}:${Math.random()}`).slice(0, 32);
  }

  function pickRandomBucket100(randomFn) {
    if (typeof randomFn === "function") {
      const raw = Number(randomFn());
      if (Number.isFinite(raw)) {
        const clamped = Math.min(0.9999999999, Math.max(0, raw));
        return Math.floor(clamped * 100);
      }
    }
    const buf =
      typeof randomBytes === "function"
        ? randomBytes(4)
        : globalThis.crypto.getRandomValues(new Uint8Array(4));
    const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    return dv.getUint32(0, false) % 100;
  }

  function pickLeastLoadedNode(nodes, viewerSeedHex) {
    if (nodes.length === 0) return null;
    if (nodes.length === 1) return nodes[0];

    let minCount = Infinity;
    for (const n of nodes) {
      const c = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
      if (c < minCount) minCount = c;
    }

    let best = null;
    let bestTieHash = null;
    const seedStr = String(viewerSeedHex || "");

    for (const n of nodes) {
      const c = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
      if (c !== minCount) continue;
      const nodeIdStr = String(n.nodeId || "");
      const tieHash = sha512Hex(`${seedStr}${nodeIdStr}`);
      if (
        best === null ||
        tieHash < bestTieHash ||
        (tieHash === bestTieHash && nodeIdStr < String(best.nodeId || ""))
      ) {
        best = n;
        bestTieHash = tieHash;
      }
    }
    return best;
  }

  function selectRouteTarget(
    policy,
    healthyWebNodes,
    {
      viewerSeedHex = "",
      requestedVariant = null,
      maxViewersPerNode = defaultMaxViewersPerNode,
      randomFn = null,
    } = {}
  ) {
    if (!Array.isArray(healthyWebNodes) || healthyWebNodes.length === 0) {
      return null;
    }

    let enforceCap = false;
    let cap = null;
    if (fallbackToDefaultCap) {
      cap =
        Number.isFinite(maxViewersPerNode) && maxViewersPerNode > 0
          ? maxViewersPerNode
          : defaultMaxViewersPerNode;
      enforceCap = Number.isFinite(cap) && cap > 0;
    } else if (Number.isInteger(maxViewersPerNode) && maxViewersPerNode > 0) {
      cap = maxViewersPerNode;
      enforceCap = true;
    }

    const candidates = [];
    for (const n of healthyWebNodes) {
      if (!n || typeof n !== "object") continue;
      if (n.healthy === false) continue;
      if (n.role !== undefined && n.role !== "web") continue;
      if (enforceCap) {
        const vc = Number.isFinite(n.viewerCount) && n.viewerCount >= 0 ? n.viewerCount : 0;
        if (vc >= cap) continue;
      }
      candidates.push(n);
    }
    if (candidates.length === 0) return null;

    const p = isPlainObject(policy?.payload) ? policy.payload : policy;
    const isSticky = p?.sticky !== false;
    const seedStr = isSticky ? String(viewerSeedHex || "") : generateEphemeralSeedHex();

    const byVariant = new Map();
    for (const n of candidates) {
      const v = getEffectiveNodeVariant(n, p);
      let list = byVariant.get(v);
      if (!list) {
        list = [];
        byVariant.set(v, list);
      }
      list.push(n);
    }

    if (typeof requestedVariant === "string" && isValidActiveVariantOrTag(requestedVariant)) {
      const reqNodes = byVariant.get(requestedVariant);
      if (reqNodes && reqNodes.length > 0) {
        return pickLeastLoadedNode(reqNodes, seedStr);
      }
    }

    const mode = p?.mode;

    if (mode === "manual-pin") {
      if (typeof p.pinnedNodeId === "string") {
        const pinned = candidates.find((n) => n.nodeId === p.pinnedNodeId);
        if (pinned) return pinned;
      }
      return pickLeastLoadedNode(candidates, seedStr);
    }

    if (mode === "blue-green") {
      const active = isValidActiveVariantOrTag(p.activeVariant) ? p.activeVariant : "blue";
      const activeNodes = byVariant.get(active);
      if (activeNodes && activeNodes.length > 0) {
        return pickLeastLoadedNode(activeNodes, seedStr);
      }
      if (active === "blue" && byVariant.has("green")) {
        return pickLeastLoadedNode(byVariant.get("green"), seedStr);
      }
      if (active === "green" && byVariant.has("blue")) {
        return pickLeastLoadedNode(byVariant.get("blue"), seedStr);
      }
      return pickLeastLoadedNode(candidates, seedStr);
    }

    if (mode === "ab-weighted" && isPlainObject(p.weights)) {
      const healthyWeighted = [];
      let totalHealthyWeight = 0;
      const sortedVariants = Object.keys(p.weights).sort();
      for (const variant of sortedVariants) {
        const w = p.weights[variant];
        if (!Number.isInteger(w) || w <= 0) continue;
        const list = byVariant.get(variant);
        if (!list || list.length === 0) continue;
        healthyWeighted.push([variant, w, list]);
        totalHealthyWeight += w;
      }

      if (totalHealthyWeight > 0) {
        let bucket;
        if (isSticky || nonStickyBucketMode === "sha512-ephemeral") {
          const clusterPart = typeof p.clusterId === "string" ? p.clusterId : "";
          const digest = sha512(utf8Enc.encode(`${clusterPart}${seedStr}`));
          const dv = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
          bucket = dv.getUint32(0, false) % 100;
        } else {
          bucket = pickRandomBucket100(randomFn);
        }
        const scaled = bucket * totalHealthyWeight;
        let cumulative = 0;
        for (const [, w, list] of healthyWeighted) {
          cumulative += w * 100;
          if (scaled < cumulative) {
            return pickLeastLoadedNode(list, seedStr);
          }
        }
        return pickLeastLoadedNode(healthyWeighted[healthyWeighted.length - 1][2], seedStr);
      }
    }

    return pickLeastLoadedNode(candidates, seedStr);
  }

  return { getEffectiveNodeVariant, selectRouteTarget };
}
