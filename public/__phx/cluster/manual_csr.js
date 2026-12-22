// ============================================================================
// phx.page Cluster Offline Manual CSR / Signed Certificate Bundle Fallback
// ============================================================================
// Zero-signaling offline enrollment workflow: joiner generates a local
// ML-DSA-87 node keypair & public CSR, controller signs the CSR offline into
// a verified bundle (enforcing role least privilege), and joiner imports and
// validates the signed certificate against its local pending secret key.

import {
  ML_DSA_87_PUB_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  base64UrlToBytes,
} from "./core/jcs_and_ids.js";
import {
  sha512Hex,
  deriveNodeId,
  generateNodeIdentity,
  verifyNodeCertificate,
  verifyRoutingPolicy,
  verifyRevocationList,
  verifyViewerKeyPolicy,
} from "./crypto_identity.js";
import { signNodeCertificate } from "./crypto_sign.js";
import {
  canRoleServeWeb,
  defaultAllowedPortsForRole,
  validateLabelOrFallback,
  pickAutoEnrollmentVariant,
  pickAutoEnrollmentLabel,
} from "./policy_controller.js";
import {
  CERT_NOT_BEFORE_BACKDATE_MS,
  DEFAULT_MEMBER_CERT_DAYS,
} from "./cert_renewer.js";

export const MANUAL_CSR_FORMAT = "phx.cluster.csr/1";
export const MANUAL_CERT_BUNDLE_FORMAT = "phx.cluster.cert-bundle/1";

export function createManualCsrHandlers({
  vault,
  getActiveClusterId,
  setActiveClusterId,
  getLiveNodes,
  requireControllerRecord,
  ensureControllerCryptoState,
  refreshClustersCache,
  refreshCacheFromStore,
  connectCluster,
  emitState,
  log,
}) {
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
    clusterId = getActiveClusterId(),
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
        throw new Error(
          "Cannot sign control role from untrusted CSR without explicit controller override"
        );
      }
      if (!VALID_NODE_ROLES.includes(csr.requestedRole)) {
        throw new Error("Invalid role for CSR signing");
      }
      finalRole = csr.requestedRole;
    }

    const autoCtx = { activeClusterId: getActiveClusterId(), liveNodes: getLiveNodes() };
    const finalVariant = VALID_VARIANTS.includes(variant)
      ? variant
      : !canRoleServeWeb(finalRole)
        ? "primary"
        : VALID_VARIANTS.includes(csr.requestedVariant)
          ? csr.requestedVariant
          : pickAutoEnrollmentVariant(finalRole, freshRec, autoCtx);
    const finalLabel = validateLabelOrFallback(
      label || csr.requestedLabel,
      pickAutoEnrollmentLabel(finalRole, freshRec, autoCtx)
    );
    const boundedDays =
      Number.isFinite(validDays) && validDays >= 1 && validDays <= 365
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
    await refreshClustersCache();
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
    if (
      !cert ||
      !cert.payload ||
      typeof cert.payload.clusterId !== "string" ||
      typeof cert.payload.nodeId !== "string"
    ) {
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
    setActiveClusterId(clusterId);
    await refreshCacheFromStore();
    log(`[cluster] Imported signed certificate for node ${nodeId} into cluster ${clusterId}`);

    if (autoConnect) {
      await connectCluster(clusterId, { serveWeb: webAllowed });
    }
    return { clusterId, nodeId, cert };
  }

  return {
    generateManualCsr,
    signManualCsr,
    importManualCert,
  };
}
