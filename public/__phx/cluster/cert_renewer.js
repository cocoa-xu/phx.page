// ============================================================================
// phx.page Cluster Certificate Renewal & In-Band Cert Update Controller
// ============================================================================
// Handles 7d/1d proactive controller certificate renewal, legacy >7d re-sign,
// 30d local member certificate re-sign when the vault holds the root key,
// in-band `cluster-node-cert-update` ack tracking, and retry backoff cleanup.

import {
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  normalizeViewerAccessMode,
  base64UrlToBytes,
} from "./core/jcs_and_ids.js";
import { computeClusterViewerKnockHash } from "./crypto_identity.js";
import { signNodeCertificate, signViewerKeyPolicy } from "./crypto_sign.js";
import {
  defaultAllowedPortsForRole,
  validateLabelOrFallback,
} from "./policy_controller.js";

export const CONTROL_CERT_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const CONTROL_CERT_RENEW_WINDOW_MS = 24 * 60 * 60 * 1000;
export const CERT_RENEW_RETRY_BACKOFF_MS = 5 * 60 * 1000;
export const CERT_UPDATE_ACK_TIMEOUT_MS = 15_000;
export const MEMBER_CERT_RENEW_WINDOW_MS = 24 * 60 * 60 * 1000;
export const CERT_NOT_BEFORE_BACKDATE_MS = 5 * 60 * 1000;
export const DEFAULT_MEMBER_CERT_DAYS = 30;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;

export function createCertRenewer({
  vault,
  currentTimeMs,
  controlCertTtlMs = CONTROL_CERT_TTL_MS,
  controlCertRenewWindowMs = CONTROL_CERT_RENEW_WINDOW_MS,
  certRenewRetryDelayMs = CERT_RENEW_RETRY_BACKOFF_MS,
  certUpdateAckTimeoutMs = CERT_UPDATE_ACK_TIMEOUT_MS,
  getSessionGen,
  isIntentionalDisconnect,
  getActiveClusterId,
  getActiveNodeId,
  getConnectionState,
  getActiveRecordCached,
  isClusterWsOpen,
  sendClusterWs,
  forceReconnectSocket,
  refreshClustersCache,
  updateMeshLocalCert,
  emitState,
  log,
}) {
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

  let certRenewTimer = null;
  let certUpdateAckTimer = null;
  let pendingCertUpdateExpiresAt = 0;
  let pendingCertUpdatePrevExpiresAt = 0;
  let pendingCertUpdateRecord = null;
  let serverConfirmedCertExpiresAt = 0;
  let certUpdateConsecutiveFailures = 0;

  function clearPendingCertUpdate() {
    if (certUpdateAckTimer) {
      clearTimeout(certUpdateAckTimer);
      certUpdateAckTimer = null;
    }
    pendingCertUpdateExpiresAt = 0;
    pendingCertUpdatePrevExpiresAt = 0;
    pendingCertUpdateRecord = null;
  }

  function clearCertRenewTimer() {
    if (certRenewTimer) {
      clearTimeout(certRenewTimer);
      certRenewTimer = null;
    }
  }

  function clearAllTimers() {
    clearPendingCertUpdate();
    clearCertRenewTimer();
  }

  function resetSession() {
    serverConfirmedCertExpiresAt = 0;
    certUpdateConsecutiveFailures = 0;
    clearAllTimers();
  }

  function hasActiveTimers() {
    return Boolean(certRenewTimer || certUpdateAckTimer);
  }

  function recordServerConfirmedExpiresAt(exp) {
    clearPendingCertUpdate();
    certUpdateConsecutiveFailures = 0;
    serverConfirmedCertExpiresAt = Number.isSafeInteger(exp) && exp > 0 ? exp : 0;
  }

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
              allowedPorts: Array.from(
                new Set([
                  ...(Array.isArray(prevPayload.allowedPorts) ? prevPayload.allowedPorts : []),
                  ...defaultAllowedPortsForRole(role),
                ])
              ).sort((a, b) => a - b),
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
        await refreshClustersCache();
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
            accessMode: normalizeViewerAccessMode(cur.approvalMode, "approval"),
            updatedAt: now,
          });
        }
        return next;
      },
      { nodeId: record.nodeIdentity.nodeId, pinTab }
    );
    await refreshClustersCache();
    return updated;
  }

  function scheduleControllerCertRenewal(record, gen, { delayOverrideMs = null } = {}) {
    clearCertRenewTimer();
    if (gen !== getSessionGen() || isIntentionalDisconnect()) return;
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
    const nid = record.nodeIdentity?.nodeId || getActiveNodeId();

    certRenewTimer = setTimeout(() => {
      certRenewTimer = null;
      if (gen !== getSessionGen() || isIntentionalDisconnect() || getActiveClusterId() !== cid) {
        return;
      }
      void (async () => {
        try {
          const latestRec = await vault.getCluster(cid, { nodeId: nid });
          if (gen !== getSessionGen() || isIntentionalDisconnect() || !latestRec) return;
          const latestExp = latestRec.nodeCert?.payload?.expiresAt || 0;
          const serverSynced =
            getConnectionState() !== "connected" ||
            (serverConfirmedCertExpiresAt > 0 && latestExp <= serverConfirmedCertExpiresAt);
          if (serverSynced && latestExp - currentTimeMs() > resolvedControlCertRenewWindowMs) {
            scheduleControllerCertRenewal(latestRec, gen);
            return;
          }
          const refreshed =
            latestExp - currentTimeMs() > resolvedControlCertRenewWindowMs
              ? latestRec
              : await ensureControllerCryptoState(latestRec, { pinTab: false });
          if (gen !== getSessionGen() || isIntentionalDisconnect()) return;
          if (refreshed?.nodeCert) {
            const refreshedExp = refreshed.nodeCert.payload?.expiresAt || 0;
            updateMeshLocalCert?.(refreshed.nodeCert);
            emitState();
            log(`[cluster] Proactively renewed controller certificate for ${cid}`);
            if (getConnectionState() === "connected") {
              if (isClusterWsOpen()) {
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
                    gen !== getSessionGen() ||
                    isIntentionalDisconnect() ||
                    getActiveClusterId() !== cid ||
                    pendingCertUpdateExpiresAt !== refreshedExp
                  ) {
                    return;
                  }
                  certUpdateConsecutiveFailures += 1;
                  clearPendingCertUpdate();
                  log(`[cluster] Timed out waiting for certificate update ack for ${cid}`);
                  if (getConnectionState() === "connected") {
                    forceReconnectSocket?.();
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
              if (forceReconnectSocket?.()) {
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
          if (gen === getSessionGen() && !isIntentionalDisconnect() && getActiveClusterId() === cid) {
            scheduleControllerCertRenewal(record, gen, {
              delayOverrideMs: resolvedCertRenewRetryDelayMs,
            });
          }
        }
      })();
    }, delayMs);
    certRenewTimer.unref?.();
  }

  function handleCertUpdated(msg, gen) {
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
        scheduleControllerCertRenewal(confirmedRec, gen);
      } else {
        scheduleControllerCertRenewal(confirmedRec, gen, {
          delayOverrideMs: resolvedCertRenewRetryDelayMs,
        });
      }
    }
  }

  function handleCertUpdateError(code, gen) {
    if (
      (code !== "cert_update_rejected" && code !== "rate_limited") ||
      pendingCertUpdateExpiresAt <= 0
    ) {
      return false;
    }
    const failedRec = pendingCertUpdateRecord || getActiveRecordCached();
    clearPendingCertUpdate();
    if (code === "cert_update_rejected") {
      certUpdateConsecutiveFailures += 1;
    }
    if (
      code === "cert_update_rejected" &&
      certUpdateConsecutiveFailures >= 2 &&
      getConnectionState() === "connected"
    ) {
      forceReconnectSocket?.();
    }
    if (failedRec) {
      scheduleControllerCertRenewal(failedRec, gen, {
        delayOverrideMs: resolvedCertRenewRetryDelayMs,
      });
    }
    return true;
  }

  return {
    resolvedControlCertTtlMs,
    ensureControllerCryptoState,
    scheduleControllerCertRenewal,
    clearPendingCertUpdate,
    clearCertRenewTimer,
    clearAllTimers,
    resetSession,
    hasActiveTimers,
    recordServerConfirmedExpiresAt,
    handleCertUpdated,
    handleCertUpdateError,
  };
}
