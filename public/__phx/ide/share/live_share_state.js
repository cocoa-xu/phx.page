// Unified Live Preview state, tab cluster persistence, projection helpers,
// pending-guest arming guard, and shared DOM/action utilities.

import { copyTextWithFallback, triggerBlobDownload } from "../../shared/clipboard_download.js";

export const P2P_ACCESS_MODE_STORAGE_KEY = "phx_poc_p2p_access_mode";
export const PHX_SHARE_CLUSTER_ID_PREFIX = "phx_share_cluster_id_";
export const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;
export const MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH = 4;
export const P2P_PENDING_ARM_DELAY_MS = 450;

const CLUSTER_ID_RE = /^[a-z2-7]{26}$/;
export function normalizeP2pAccessMode(raw, fallback = "approval") {
  if (raw === "approval" || raw === "secret" || raw === "open") return raw;
  if (raw === "public") return "open";
  return fallback;
}

export function createDefaultVaultStatus() {
  return {
    mode: "ram", locked: false, needsUnlock: false,
    vaultChangedInAnotherTab: false, hasEncryptedVault: false, vaultProbeState: "unknown",
  };
}

export function createEmptyClusterShareState(approvalMode = "approval") {
  return {
    shareState: "off", activeCluster: null, activeClusterId: null, connectionState: "offline",
    signalingOffline: false, nodes: [], isEphemeral: false, isPinnedPermanent: false,
    clusterViewerCount: 0, localViewerCount: 0, activePeers: [], pendingPeers: [],
    approvalMode: normalizeP2pAccessMode(approvalMode, "approval"),
    lastError: null, vaultStatus: createDefaultVaultStatus(),
  };
}

export function yieldBeforeHeavyCrypto() {
  return new Promise((resolve) => {
    if (typeof requestAnimationFrame === "function") requestAnimationFrame(() => setTimeout(resolve, 0));
    else setTimeout(resolve, 0);
  });
}

export function sanitizeVaultFilenameSlug(name, fallbackId = "") {
  const raw = String(name || "")
    .toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
  return raw || (fallbackId ? `cluster-${fallbackId.slice(0, 8)}` : "project");
}

export const nodeRoleLabel = (role) => (role === "db" ? "Database node" : "Worker node");
export const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

export function createEl(doc, tag, className, text) {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

export function createBtn(doc, className, text, onClick, attrs = null) {
  const btn = createEl(doc, "button", className, text);
  btn.type = "button";
  if (attrs) for (const [k, v] of Object.entries(attrs)) btn.setAttribute(k, v);
  if (onClick) btn.addEventListener("click", onClick);
  return btn;
}

export function deriveShareProjection(rawSt, fallbackApprovalMode = "approval") {
  const st = rawSt && typeof rawSt === "object" ? rawSt : {};
  const activeCluster = st.activeCluster || null;
  const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
  const role = activeCluster?.role || "control";
  const connectionState = st.connectionState || "offline";
  const viewerCount = Number.isFinite(st.clusterViewerCount)
    ? st.clusterViewerCount
    : Number.isFinite(st.localViewerCount) ? st.localViewerCount : 0;
  const approvalMode = normalizeP2pAccessMode(
    st.approvalMode,
    normalizeP2pAccessMode(fallbackApprovalMode, "approval")
  );

  return {
    state: typeof st.shareState === "string" ? st.shareState : "off",
    signalingOffline: Boolean(st.signalingOffline),
    activeCluster,
    activeClusterId: st.activeClusterId || activeCluster?.clusterId || null,
    connectionState, liveNodes,
    isMultiNode: liveNodes.length >= 2,
    isController: activeCluster ? Boolean(activeCluster.isController) : true,
    isMember: Boolean(activeCluster && !activeCluster.isController),
    role,
    isNonWebMember: Boolean(
      activeCluster && (role === "db" || role === "worker") &&
      (connectionState === "connected" || connectionState === "connecting")
    ),
    isEphemeral: Boolean(st.isEphemeral ?? activeCluster?.isEphemeral),
    isPinnedPermanent: Boolean(st.isPinnedPermanent),
    shareUrl: typeof activeCluster?.shareUrl === "string" ? activeCluster.shareUrl : "",
    viewerCount,
    activePeers: Array.isArray(st.activePeers) ? st.activePeers : [],
    pendingPeers: Array.isArray(st.pendingPeers) ? st.pendingPeers : [],
    approvalMode,
    error: st.lastError || null,
    vaultStatus: st.vaultStatus || createDefaultVaultStatus(),
  };
}

export function createLiveShareState(ctx) {
  function loadSavedP2pAccessMode() {
    try {
      return normalizeP2pAccessMode(ctx.win?.localStorage?.getItem?.(P2P_ACCESS_MODE_STORAGE_KEY), "approval");
    } catch { return "approval"; }
  }

  function getActiveProjectField(field, fallback) {
    try {
      const val = ctx.state.workspaceDbInstance?.getActiveProject?.()?.[field];
      return typeof val === "string" && val.trim() ? val.trim() : fallback;
    } catch { return fallback; }
  }

  const getActiveProjectSlug = () => getActiveProjectField("slug", "default");
  const getActiveProjectName = () => getActiveProjectField("name", "Live Preview");

  function readTabShareClusterId(slug = getActiveProjectSlug()) {
    try {
      const raw = ctx.win?.sessionStorage?.getItem?.(`${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`);
      return typeof raw === "string" && CLUSTER_ID_RE.test(raw) ? raw : null;
    } catch { return null; }
  }

  function writeTabShareClusterId(clusterId, slug = getActiveProjectSlug()) {
    try {
      const ss = ctx.win?.sessionStorage;
      if (!ss) return;
      const key = `${PHX_SHARE_CLUSTER_ID_PREFIX}${slug}`;
      if (typeof clusterId === "string" && CLUSTER_ID_RE.test(clusterId)) ss.setItem(key, clusterId);
      else ss.removeItem(key);
    } catch {}
  }

  function clearTabShareClusterIds(extraSlug = null) {
    const oldIds = new Set();
    try {
      const ss = ctx.win?.sessionStorage;
      if (ss) {
        const take = (k) => {
          const v = ss.getItem(k);
          if (typeof v === "string" && CLUSTER_ID_RE.test(v)) oldIds.add(v);
          ss.removeItem(k);
        };
        take(`${PHX_SHARE_CLUSTER_ID_PREFIX}${getActiveProjectSlug()}`);
        if (typeof extraSlug === "string" && extraSlug.trim()) take(`${PHX_SHARE_CLUSTER_ID_PREFIX}${extraSlug.trim()}`);
        for (let i = ss.length - 1; i >= 0; i--) {
          const k = ss.key(i);
          if (typeof k === "string" && k.startsWith(PHX_SHARE_CLUSTER_ID_PREFIX)) take(k);
        }
      }
    } catch {}
    const mgr = ctx.state.clusterManagerInstance;
    if (mgr) {
      const activeCid = mgr.getState?.()?.activeClusterId;
      if (activeCid && mgr.isEphemeralCluster?.(activeCid)) oldIds.add(activeCid);
      for (const oldCid of oldIds) {
        if (mgr.isEphemeralCluster?.(oldCid)) void mgr.deleteCluster(oldCid).catch(() => {});
      }
    }
  }

  const initialApprovalMode = loadSavedP2pAccessMode();
  const state = {
    approvalMode: initialApprovalMode, actionInFlight: false, actionGen: 0,
    copyTimer: null, previewCopyTimer: null, lastQrUrl: null,
    lastPendingRenderKey: "", lastPendingIdsKey: "", displayedPendingIds: [], lastViewersRenderKey: "",
    pendingArmUntil: 0, pendingArmTimer: null, modalView: "main", backupTab: "export",
    unlockPromptPending: false, unlockUserBack: false, lastVaultChanged: false,
    showReplaceVaultBox: false, importFileText: "", promoteBindingNote: "",
    rotateConfirmPending: false, modalTransientError: "",
    lastState: createEmptyClusterShareState(initialApprovalMode),
  };

  const clearTimer = (key) => { if (state[key]) { clearTimeout(state[key]); state[key] = null; } };
  const setPendingArming = (on) => {
    ctx.$("p2p-knock-toast")?.classList.toggle("is-arming", on);
    ctx.$("p2p-pending-section")?.classList.toggle("is-arming", on);
  };
  const setHidden = (id, hidden) => ctx.$(id)?.classList.toggle("hidden", Boolean(hidden));
  const setHiddenMany = (map) => { for (const [id, hidden] of Object.entries(map)) setHidden(id, hidden); };
  const setText = (id, text) => { const el = ctx.$(id); if (el) el.textContent = text; };
  const setErrorBox = (id, msg) => {
    const el = ctx.$(id);
    if (!el) return;
    el.textContent = msg || "";
    el.classList.toggle("hidden", !msg);
  };
  const clearInputs = (ids) => { for (const id of ids) { const el = ctx.$(id); if (el) el.value = ""; } };
  const scrollModalTop = () => { const c = ctx.$("p2p-modal-card"); if (c) c.scrollTop = 0; };
  const onClick = (id, fn) => ctx.$(id)?.addEventListener("click", fn);

  function setSegmented(containerId, attr, activeValue, { ariaAttr = "aria-checked", disabled } = {}) {
    ctx.$(containerId)?.querySelectorAll(`[${attr}]`).forEach((btn) => {
      const active = btn.getAttribute(attr) === activeValue;
      btn.classList.toggle("active", active);
      btn.setAttribute(ariaAttr, active ? "true" : "false");
      if (disabled !== undefined) btn.disabled = Boolean(disabled);
    });
  }

  function bindSegmented(containerId, attr, allowed, onSelect) {
    onClick(containerId, (ev) => {
      const btn = ev.target?.closest?.(`[${attr}]`);
      if (!btn || btn.disabled) return;
      const val = btn.getAttribute(attr);
      if (allowed.includes(val)) onSelect(val);
    });
  }

  const isSessionTainted = () => Boolean(ctx.stores.trustStore?.getState?.().sessionTaintedByUntrustedImport);
  const createEmptyState = (overrides = null) => {
    const base = createEmptyClusterShareState(state.approvalMode);
    return overrides ? { ...base, ...overrides } : base;
  };
  const projectShareState = (rawSt) => deriveShareProjection(rawSt || state.lastState, state.approvalMode);
  const getCurrentShareStateSnapshot = () =>
    ctx.state.clusterManagerInstance ? ctx.state.clusterManagerInstance.getState() : state.lastState;
  const renderUi = (st) => ctx.actions.renderP2pShareUi?.(st ?? getCurrentShareStateSnapshot());

  function syncLastState(proj) {
    state.lastState = {
      shareState: proj.state, activeCluster: proj.activeCluster, activeClusterId: proj.activeClusterId,
      connectionState: proj.connectionState, signalingOffline: proj.signalingOffline, nodes: proj.liveNodes,
      isEphemeral: proj.isEphemeral, isPinnedPermanent: proj.isPinnedPermanent,
      clusterViewerCount: proj.viewerCount, localViewerCount: proj.viewerCount,
      activePeers: proj.activePeers, pendingPeers: proj.pendingPeers,
      approvalMode: proj.approvalMode, lastError: proj.error, vaultStatus: proj.vaultStatus,
    };
  }

  const isP2pPendingActionArmed = () => Date.now() >= state.pendingArmUntil;
  function armP2pPendingActions() {
    state.pendingArmUntil = Date.now() + P2P_PENDING_ARM_DELAY_MS;
    setPendingArming(true);
    clearTimer("pendingArmTimer");
    state.pendingArmTimer = setTimeout(() => { state.pendingArmTimer = null; setPendingArming(false); }, P2P_PENDING_ARM_DELAY_MS);
  }
  function disarmP2pPendingActions() {
    state.pendingArmUntil = 0;
    clearTimer("pendingArmTimer");
    setPendingArming(false);
  }

  const resetP2pCopyButton = () => { clearTimer("copyTimer"); setText("btn-p2p-copy", "Copy link"); };
  const resetPreviewShareCopyFeedback = () => clearTimer("previewCopyTimer");

  function flashPreviewShareCopied() {
    resetPreviewShareCopyFeedback();
    setText("preview-share-copy-label", "Copied");
    state.previewCopyTimer = setTimeout(() => { state.previewCopyTimer = null; renderUi(); }, 1800);
  }

  function flashButtonCopied(btn, idleText, ms = 1600, timerKey = null) {
    if (!btn) return;
    if (timerKey) clearTimer(timerKey);
    btn.textContent = "Copied";
    const id = setTimeout(() => {
      if (timerKey) state[timerKey] = null;
      btn.textContent = idleText;
    }, ms);
    if (timerKey) state[timerKey] = id;
  }

  function setP2pQrPlaceholder(label) {
    const qrBox = ctx.$("p2p-qr-box");
    if (!qrBox || !ctx.doc) return;
    state.lastQrUrl = null;
    qrBox.classList.add("is-empty");
    qrBox.replaceChildren(createEl(ctx.doc, "span", "p2p-qr-placeholder", label));
  }

  function setP2pBackupMessage(msg, isError = false) {
    const msgEl = ctx.$("p2p-backup-msg");
    if (!msgEl) return;
    msgEl.textContent = msg || "";
    msgEl.classList.remove("is-ok", "is-error");
    msgEl.classList.toggle("hidden", !msg);
    if (msg) msgEl.classList.add(isError ? "is-error" : "is-ok");
  }
  const setP2pPromoteError = (msg) => setErrorBox("p2p-promote-error", msg);

  const copyText = (text, fallbackInput = null) =>
    text ? copyTextWithFallback(text, { fallbackInput, nav: ctx.nav, doc: ctx.doc }) : Promise.resolve(false);
  const downloadVaultJson = (filename, jsonText) =>
    triggerBlobDownload(jsonText, filename, {
      mimeType: "application/json", doc: ctx.doc, urlApi: ctx.win?.URL || (typeof URL !== "undefined" ? URL : null),
    });

  async function withDisabled(btn, fn, { renderAfter = false } = {}) {
    if (!btn) return;
    btn.disabled = true;
    try { return await fn(); }
    finally { btn.disabled = false; if (renderAfter) renderUi(); }
  }

  async function runAction({ btnId = null, busyText = null, idleText = null, preRender = false, respectCancel = false, onError = null, run }) {
    if (state.actionInFlight) return;
    const myActionGen = ++state.actionGen;
    const myCancelGen = ctx.state.p2pCancelGen;
    state.actionInFlight = true;
    const btn = btnId ? ctx.$(btnId) : null;
    if (btn) { btn.disabled = true; if (busyText) btn.textContent = busyText; }
    if (preRender) renderUi();
    try {
      return await run({ myActionGen, myCancelGen, isCancelled: () => myCancelGen !== ctx.state.p2pCancelGen });
    } catch (err) {
      if (!respectCancel || myCancelGen === ctx.state.p2pCancelGen) onError?.(err);
    } finally {
      if (btn) { btn.disabled = false; if (idleText) btn.textContent = idleText; }
      if (myActionGen === state.actionGen) state.actionInFlight = false;
      renderUi();
    }
  }

  const shared = {
    loadSavedP2pAccessMode, getActiveProjectSlug, getActiveProjectName,
    readTabShareClusterId, writeTabShareClusterId, clearTabShareClusterIds,
    deriveShareProjection: projectShareState, getCurrentShareStateSnapshot,
    isP2pPendingActionArmed, armP2pPendingActions, resetP2pCopyButton,
    resetPreviewShareCopyFeedback, flashPreviewShareCopied,
    setP2pQrPlaceholder, setP2pBackupMessage, setP2pPromoteError,
  };
  ctx.register({ ...shared, getP2pApprovalMode: () => state.approvalMode });

  return {
    ...shared, state, yieldBeforeHeavyCrypto, sanitizeVaultFilenameSlug,
    createEmptyState, syncLastState, isSessionTainted, disarmP2pPendingActions,
    copyText, downloadVaultJson, setHidden, setHiddenMany, setText, setErrorBox,
    clearInputs, scrollModalTop, onClick, setSegmented, bindSegmented,
    flashButtonCopied, withDisabled, renderUi, runAction,
  };
}
