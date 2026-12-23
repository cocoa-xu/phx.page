// Viewer-side WebRTC DataChannel mutual authentication helper:
//   - v2 ("secret"): HMAC-SHA256 DTLS channel binding using #k=<viewerKey>
//   - v3 ("keyless"): ML-DSA-87 nodeCert + DTLS-bound host signature pinned to clusterId
import {
  NONCE_HEX_RE,
  randomHex,
  extractDtlsFingerprintFromSdp,
  computeAuthProof,
  verifyAuthProof,
} from "../../p2p_protocol.js";
import {
  CLUSTER_ID_RE,
  verifyNodeCertificate,
  verifyViewerHostAuth,
} from "../../cluster_crypto.js";

const WEB_SERVE_ROLES = new Set(["control", "web"]);

export async function buildViewerAuthResponse({
  payload,
  session,
  isClusterMode,
  effectiveRoomId,
  secret,
}) {
  if (payload?.type !== undefined && payload.type !== "auth-challenge") {
    return { ok: false, error: "Host sent invalid authentication challenge", authFailed: true };
  }
  const hostNonce = typeof payload?.hostNonce === "string" ? payload.hostNonce : "";
  if (!NONCE_HEX_RE.test(hostNonce)) {
    return { ok: false, error: "Host sent invalid authentication challenge", authFailed: true };
  }
  const viewerDtlsFp = extractDtlsFingerprintFromSdp(session.pc?.localDescription?.sdp);
  const hostDtlsFp = extractDtlsFingerprintFromSdp(session.pc?.remoteDescription?.sdp);
  if (!viewerDtlsFp || !hostDtlsFp) {
    return {
      ok: false,
      error: "Authentication failed (missing WebRTC DTLS fingerprint)",
      authFailed: true,
    };
  }

  const challengeMode = payload?.authMode === "keyless" ? "keyless" : "secret";
  const viewerNonce = randomHex(32);

  if (challengeMode === "keyless") {
    if (!isClusterMode || !CLUSTER_ID_RE.test(effectiveRoomId)) {
      return {
        ok: false,
        error: "Keyless authentication is only permitted in cluster mode",
        authFailed: true,
      };
    }
    return {
      ok: true,
      pendingAuth: { authMode: "keyless", hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp },
      responsePayload: {
        type: "auth-response",
        authMode: "keyless",
        viewerNonce,
        caps: ["preview-reload"],
      },
    };
  }

  if (typeof secret !== "string" || secret.length < 16) {
    return {
      ok: false,
      error: "This preview requires a secret share link (#k=...).",
      authFailed: true,
      reason: "secret_required",
    };
  }

  const viewerProof = await computeAuthProof(secret, {
    roomId: effectiveRoomId,
    hostNonce,
    viewerNonce,
    hostDtlsFp,
    viewerDtlsFp,
    role: "viewer",
  });
  return {
    ok: true,
    pendingAuth: { authMode: "secret", hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp },
    responsePayload: {
      type: "auth-response",
      authMode: "secret",
      viewerNonce,
      proof: viewerProof,
      caps: ["preview-reload"],
    },
  };
}

export async function verifyViewerAuthOk({
  payload,
  authCtx,
  session,
  isClusterMode,
  effectiveRoomId,
  secret,
  now = () => Date.now(),
}) {
  if (!authCtx || (payload?.type !== undefined && payload.type !== "auth-ok")) {
    return false;
  }
  const currentViewerFp = extractDtlsFingerprintFromSdp(session.pc?.localDescription?.sdp);
  const currentHostFp = extractDtlsFingerprintFromSdp(session.pc?.remoteDescription?.sdp);
  const fpStable =
    Boolean(currentViewerFp && currentHostFp) &&
    currentViewerFp === authCtx.viewerDtlsFp &&
    currentHostFp === authCtx.hostDtlsFp;
  if (!fpStable) return false;

  if (authCtx.authMode === "keyless") {
    if (
      !isClusterMode ||
      !CLUSTER_ID_RE.test(effectiveRoomId) ||
      payload?.authMode !== "keyless" ||
      !payload?.nodeCert ||
      typeof payload?.hostSigB64 !== "string"
    ) {
      return false;
    }
    const certRes = verifyNodeCertificate(payload.nodeCert, {
      expectedClusterId: effectiveRoomId,
      now: now(),
    });
    if (!certRes.ok || !WEB_SERVE_ROLES.has(certRes.payload?.role)) {
      return false;
    }
    const sigRes = verifyViewerHostAuth(payload.hostSigB64, certRes.nodePubKey, {
      clusterId: effectiveRoomId,
      nodeId: certRes.payload.nodeId,
      hostNonce: authCtx.hostNonce,
      viewerNonce: authCtx.viewerNonce,
      hostDtlsFp: authCtx.hostDtlsFp,
      viewerDtlsFp: authCtx.viewerDtlsFp,
    });
    return sigRes.ok === true;
  }

  const hostProof = typeof payload?.hostProof === "string" ? payload.hostProof : "";
  return await verifyAuthProof(
    secret,
    {
      roomId: effectiveRoomId,
      hostNonce: authCtx.hostNonce,
      viewerNonce: authCtx.viewerNonce,
      hostDtlsFp: authCtx.hostDtlsFp,
      viewerDtlsFp: authCtx.viewerDtlsFp,
      role: "host",
    },
    hostProof
  );
}
