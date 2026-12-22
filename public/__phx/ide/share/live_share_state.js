// Unified Live Preview state, tab cluster persistence, projection helpers,
// pending-guest arming guard, and shared UI feedback utilities.

import { copyTextWithFallback, triggerBlobDownload } from "../../shared/clipboard_download.js";

export const P2P_ACCESS_MODE_STORAGE_KEY = "phx_poc_p2p_access_mode";
export const PHX_SHARE_CLUSTER_ID_PREFIX = "phx_share_cluster_id_";
export const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;
export const MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH = 4;
export const P2P_PENDING_ARM_DELAY_MS = 450;

const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;

export function createDefaultVaultStatus() {
  return {
    mode: "ram",
    locked: false,
    needsUnlock: false,
    vaultChangedInAnotherTab: false,
    hasEncryptedVault: false,
    vaultProbeState: "unknown",
  };
}

export function createEmptyClusterShareState(approvalMode = "approval") {
  return {
    shareState: "off",
    activeCluster: null,
    activeClusterId: null,
    connectionState: "offline",
    signalingOffline: false,
    nodes: [],
    isEphemeral: false,
    isPinnedPermanent: false,
    clusterViewerCount: 0,
    localViewerCount: 0,
    activePeers: [],
    pendingPeers: [],
    approvalMode: approvalMode === "open" ? "open" : "approval",
    lastError: null,
    vaultStatus: createDefaultVaultStatus(),
  };
}

export function yieldBeforeHeavyCrypto() {
  return new Promise((resolve) => {
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => setTimeout(resolve, 0));
    } else {
      setTimeout(resolve, 0);
    }
  });
}

export function sanitizeVaultFilenameSlug(name, fallbackId = "") {
  const raw = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return raw || (fallbackId ? `cluster-${fallbackId.slice(0, 8)}` : "project");
}

export function deriveShareProjection(rawSt, fallbackApprovalMode = "approval") {
  const st = rawSt && typeof rawSt === "object" ? rawSt : {};
  const activeCluster = st.activeCluster || null;
  const shareState = typeof st.shareState === "string" ? st.shareState : "off";
  const signalingOffline = Boolean(st.signalingOffline);
  const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
  const isMultiNode = liveNodes.length >= 2;
  const isController = activeCluster ? Boolean(activeCluster.isController) : true;
  const isMember = Boolean(activeCluster && !activeCluster.isController);
  const role = activeCluster?.role || "control";
  const isNonWebMember = Boolean(
    activeCluster &&
      (role === "db" || role === "worker") &&
      (st.connectionState === "connected" || st.connectionState === "connecting")
  );
  const isEphemeral = Boolean(st.isEphemeral ?? activeCluster?.isEphemeral);
  const isPinnedPermanent = Boolean(st.isPinnedPermanent);
  const shareUrl = typeof activeCluster?.shareUrl === "string" ? activeCluster.shareUrl : "";
  const viewerCount = Number.isFinite(st.clusterViewerCount)
    ? st.clusterViewerCount
    : Number.isFinite(st.localViewerCount)
      ? st.localViewerCount
      : 0;
  const activePeers = Array.isArray(st.activePeers) ? st.activePeers : [];
  const pendingPeers = Array.isArray(st.pendingPeers) ? st.pendingPeers : [];
  const approvalMode =
    st.approvalMode === "open" || st.approvalMode === "approval"
      ? st.approvalMode
      : fallbackApprovalMode === "open"
        ? "open"
        : "approval";
  const error = st.lastError || null;
  const vaultStatus = st.vaultStatus || createDefaultVaultStatus();

  return {
    state: shareState,
    signalingOffline,
    activeCluster,
    activeClusterId: st.activeClusterId || activeCluster?.clusterId || null,
    connectionState: st.connectionState || "offline",
    liveNodes,
    isMultiNode,
    isController,
    isMember,
    role,
    isNonWebMember,
    isEphemeral,
    isPinnedPermanent,
    shareUrl,
    viewerCount,
    activePeers,
    pendingPeers,
    approvalMode,
    error,
    vaultStatus,
  };
}

export function createLiveShareState(ctx) {
  function loadSavedP2pAccessMode() {
    try {
      return ctx.win?.localStorage?.getItem?.(P2P_ACCESS_MODE_STORAGE_KEY) === "open"
        ? "open"
        : "approval";
    } catch {
      return "approval";
    }
  }

  function getActiveProjectSlug() {
    try {
      const slug = ctx.state.workspaceDbInstance?.getActiveProject?.()?.slug;
      return typeof slug === "string" && slug.trim() ? slug.trim() : "default";
    } catch {
      return "default";
    }
  }

  function getActiveProjectName() {
    try {
      const name = ctx.state.workspaceDbInstance?.getActiveProject?.()?.name;
      return typeof name === "string" && name.trim() ? name.trim() : "Live Preview";
    } catch {
      return "Live Preview";
    }
  }

  function readTabShareClusterId(slug = getActiveProjectSlug()) {
    try {
      const raw = ctx.win?.sessionStorage?.getItem?.(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`);
      return typeof raw === "string" && CLUSTER_ID_RE.test(raw) ? raw : null;
    } catch {
      return null;
    }
  }

  function writeTabShareClusterId(clusterId, slug = getActiveProjectSlug()) {
    try {
      const ss = ctx.win?.sessionStorage;
      if (!ss) return;
      if (typeof clusterId === "string" && CLUSTER_ID_RE.test(clusterId)) {
        ss.setItem(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`, clusterId);
      } else {
        ss.removeItem(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`);
      }
    } catch {}
  }

  function clearTabShareClusterIds(extraSlug = null) {
    const oldIds = new Set();
    try {
      const ss = ctx.win?.sessionStorage;
      if (ss) {
        const curKey = `${PHX_SHARE_CLUSTER_ID_PREFIX}${getActiveProjectSlug()}`;
        const curVal = ss.getItem(curKey);
        if (typeof curVal === "string" && CLUSTER_ID_RE.test(curVal)) oldIds.add(curVal);
        ss.removeItem(curKey);
        if (typeof extraSlug === "string" && extraSlug.trim()) {
          const exKey = `${PHX_SHARE_CLUSTER_ID_PREFIX}${extraSlug.trim()}`;
          const exVal = ss.getItem(exKey);
          if (typeof exVal === "string" && CLUSTER_ID_RE.test(exVal)) oldIds.add(exVal);
          ss.removeItem(exKey);
        }
        for (let i = ss.length - 1; i >= 0; i--) {
          const k = ss.key(i);
          if (typeof k === "string" && k.startsWith(PHX_SHARE_CLUSTER_ID_PREFIX)) {
            const v = ss.getItem(k);
            if (typeof v === "string" && CLUSTER_ID_RE.test(v)) oldIds.add(v);
            ss.removeItem(k);
          }
        }
      }
    } catch {}
    const mgr = ctx.state.clusterManagerInstance;
    if (mgr) {
      const curSt = mgr.getState?.();
      if (curSt?.activeClusterId && mgr.isEphemeralCluster?.(curSt.activeClusterId)) {
        oldIds.add(curSt.activeClusterId);
      }
      for (const oldCid of oldIds) {
        if (mgr.isEphemeralCluster?.(oldCid)) {
          void mgr.deleteCluster(oldCid).catch(() => {});
        }
      }
    }
  }

  const initialApprovalMode = loadSavedP2pAccessMode();

  const state = {
    approvalMode: initialApprovalMode,
    actionInFlight: false,
    actionGen: 0,
    copyTimer: null,
    previewCopyTimer: null,
    lastQrUrl: null,
    lastPendingRenderKey: "",
    lastPendingIdsKey: "",
    displayedPendingIds: [],
    lastViewersRenderKey: "",
    pendingArmUntil: 0,
    pendingArmTimer: null,
    modalView: "main",
    backupTab: "export",
    unlockPromptPending: false,
    unlockUserBack: false,
    lastVaultChanged: false,
    showReplaceVaultBox: false,
    importFileText: "",
    promoteBindingNote: "",
    rotateConfirmPending: false,
    modalTransientError: "",
    lastState: createEmptyClusterShareState(initialApprovalMode),
  };

  function isSessionTainted() {
    return Boolean(ctx.stores.trustStore?.getState?.().sessionTaintedByUntrustedImport);
  }

  function createEmptyState(overrides = null) {
    const base = createEmptyClusterShareState(state.approvalMode);
    return overrides ? { ...base, ...overrides } : base;
  }

  function projectShareState(rawSt) {
    return deriveShareProjection(rawSt || state.lastState, state.approvalMode);
  }

  function getCurrentShareStateSnapshot() {
    return ctx.state.clusterManagerInstance
      ? ctx.state.clusterManagerInstance.getState()
      : state.lastState;
  }

  function isP2pPendingActionArmed() {
    return Date.now() >= state.pendingArmUntil;
  }

  function armP2pPendingActions() {
    const knockToast = ctx.$("p2p-knock-toast");
    const pendingSection = ctx.$("p2p-pending-section");
    state.pendingArmUntil = Date.now() + P2P_PENDING_ARM_DELAY_MS;
    knockToast?.classList.add("is-arming");
    pendingSection?.classList.add("is-arming");
    if (state.pendingArmTimer) clearTimeout(state.pendingArmTimer);
    state.pendingArmTimer = setTimeout(() => {
      state.pendingArmTimer = null;
      ctx.$("p2p-knock-toast")?.classList.remove("is-arming");
      ctx.$("p2p-pending-section")?.classList.remove("is-arming");
    }, P2P_PENDING_ARM_DELAY_MS);
  }

  function disarmP2pPendingActions() {
    state.pendingArmUntil = 0;
    if (state.pendingArmTimer) {
      clearTimeout(state.pendingArmTimer);
      state.pendingArmTimer = null;
    }
    ctx.$("p2p-knock-toast")?.classList.remove("is-arming");
    ctx.$("p2p-pending-section")?.classList.remove("is-arming");
  }

  function resetP2pCopyButton() {
    if (state.copyTimer) {
      clearTimeout(state.copyTimer);
      state.copyTimer = null;
    }
    const btn = ctx.$("btn-p2p-copy");
    if (btn) btn.textContent = "Copy link";
  }

  function resetPreviewShareCopyFeedback() {
    if (state.previewCopyTimer) {
      clearTimeout(state.previewCopyTimer);
      state.previewCopyTimer = null;
    }
  }

  function flashPreviewShareCopied() {
    resetPreviewShareCopyFeedback();
    const label = ctx.$("preview-share-copy-label");
    if (label) label.textContent = "Copied";
    state.previewCopyTimer = setTimeout(() => {
      state.previewCopyTimer = null;
      ctx.actions.renderP2pShareUi?.(getCurrentShareStateSnapshot());
    }, 1800);
  }

  function setP2pQrPlaceholder(label) {
    const qrBox = ctx.$("p2p-qr-box");
    if (!qrBox || !ctx.doc) return;
    state.lastQrUrl = null;
    qrBox.classList.add("is-empty");
    const span = ctx.doc.createElement("span");
    span.className = "p2p-qr-placeholder";
    span.textContent = label;
    qrBox.replaceChildren(span);
  }

  function setP2pBackupMessage(msg, isError = false) {
    const msgEl = ctx.$("p2p-backup-msg");
    if (!msgEl) return;
    if (!msg) {
      msgEl.textContent = "";
      msgEl.classList.add("hidden");
      msgEl.classList.remove("is-ok", "is-error");
      return;
    }
    msgEl.textContent = msg;
    msgEl.classList.remove("hidden", "is-ok", "is-error");
    msgEl.classList.add(isError ? "is-error" : "is-ok");
  }

  function setP2pPromoteError(msg) {
    const errEl = ctx.$("p2p-promote-error");
    if (!errEl) return;
    if (msg) {
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    } else {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
  }

  async function copyText(text, fallbackInput = null) {
    if (!text) return false;
    return copyTextWithFallback(text, {
      fallbackInput,
      nav: ctx.nav,
      doc: ctx.doc,
    });
  }

  function downloadVaultJson(filename, jsonText) {
    const urlApi = ctx.win?.URL || (typeof URL !== "undefined" ? URL : null);
    return triggerBlobDownload(jsonText, filename, {
      mimeType: "application/json",
      doc: ctx.doc,
      urlApi,
    });
  }

  const api = {
    state,
    loadSavedP2pAccessMode,
    getActiveProjectSlug,
    getActiveProjectName,
    readTabShareClusterId,
    writeTabShareClusterId,
    clearTabShareClusterIds,
    yieldBeforeHeavyCrypto,
    sanitizeVaultFilenameSlug,
    createEmptyState,
    deriveShareProjection: projectShareState,
    getCurrentShareStateSnapshot,
    isSessionTainted,
    isP2pPendingActionArmed,
    armP2pPendingActions,
    disarmP2pPendingActions,
    resetP2pCopyButton,
    resetPreviewShareCopyFeedback,
    flashPreviewShareCopied,
    setP2pQrPlaceholder,
    setP2pBackupMessage,
    setP2pPromoteError,
    copyText,
    downloadVaultJson,
  };

  ctx.register({
    loadSavedP2pAccessMode,
    getP2pApprovalMode: () => state.approvalMode,
    getActiveProjectSlug,
    getActiveProjectName,
    readTabShareClusterId,
    writeTabShareClusterId,
    clearTabShareClusterIds,
    deriveShareProjection: projectShareState,
    getCurrentShareStateSnapshot,
    isP2pPendingActionArmed,
    armP2pPendingActions,
    resetP2pCopyButton,
    resetPreviewShareCopyFeedback,
    flashPreviewShareCopied,
    setP2pQrPlaceholder,
    setP2pBackupMessage,
    setP2pPromoteError,
  });

  return api;
}
