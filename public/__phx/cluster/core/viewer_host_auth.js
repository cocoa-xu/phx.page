// ML-DSA-87 DTLS-bound host authentication verifier for keyless Public and
// Approval cluster viewers (v3). Shared by browser and Signal Worker via verify_core.
import {
  ML_DSA_87_PUB_BYTES,
  CLUSTER_ID_RE,
  NODE_ID_RE,
  SHA256_HEX_RE,
  DOM_VIEWER_HOST_AUTH,
  utf8Enc,
  concatParts,
  base64UrlToBytes,
  jcsStringify,
} from "./jcs_and_ids.js";

const DTLS_FP_UPPER_RE = /^[0-9A-F]{2}(?::[0-9A-F]{2}){31}$/;

export function createViewerHostAuthVerifier({ mlDsaVerifySafe, deriveNodeId }) {
  return function verifyViewerHostAuth(
    sigB64,
    nodePubKeyBytes,
    { clusterId, nodeId, hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp } = {}
  ) {
    if (
      typeof sigB64 !== "string" ||
      !(nodePubKeyBytes instanceof Uint8Array) ||
      nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES
    ) {
      return { ok: false, error: "Invalid viewer host auth signature or node public key" };
    }
    if (
      typeof clusterId !== "string" ||
      !CLUSTER_ID_RE.test(clusterId) ||
      typeof nodeId !== "string" ||
      !NODE_ID_RE.test(nodeId)
    ) {
      return { ok: false, error: "Invalid viewer host auth clusterId or nodeId" };
    }
    if (deriveNodeId(nodePubKeyBytes) !== nodeId) {
      return { ok: false, error: "Viewer host auth nodeId does not match node public key" };
    }
    if (
      typeof hostNonce !== "string" ||
      !SHA256_HEX_RE.test(hostNonce.toLowerCase()) ||
      typeof viewerNonce !== "string" ||
      !SHA256_HEX_RE.test(viewerNonce.toLowerCase()) ||
      typeof hostDtlsFp !== "string" ||
      !DTLS_FP_UPPER_RE.test(hostDtlsFp) ||
      typeof viewerDtlsFp !== "string" ||
      !DTLS_FP_UPPER_RE.test(viewerDtlsFp)
    ) {
      return { ok: false, error: "Invalid viewer host auth nonces or DTLS fingerprints" };
    }
    let sigBytes;
    try {
      sigBytes = base64UrlToBytes(sigB64);
    } catch {
      return { ok: false, error: "Malformed viewer host auth signature" };
    }
    const canonical = {
      clusterId,
      hostDtlsFp,
      hostNonce: hostNonce.toLowerCase(),
      nodeId,
      viewerDtlsFp,
      viewerNonce: viewerNonce.toLowerCase(),
    };
    const signingInput = concatParts(DOM_VIEWER_HOST_AUTH, utf8Enc.encode(jcsStringify(canonical)));
    if (!mlDsaVerifySafe(sigBytes, signingInput, nodePubKeyBytes)) {
      return { ok: false, error: "Viewer host auth ML-DSA-87 signature verification failed" };
    }
    return { ok: true };
  };
}
