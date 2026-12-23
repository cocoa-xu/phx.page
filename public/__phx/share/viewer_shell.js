// Share Viewer Browser UI Shell Controller (Status Bar, Popover, Overlays, Title Sync)

import { ROOM_ID_RE, randomHex } from "../../p2p_protocol.js";
import { CLUSTER_ID_RE, parseClusterShareLocation } from "../../cluster_crypto.js";
import { pruneShareSecretStorage } from "./etag_cache.js";
import {
  sanitizeClusterNodeLabel,
  resolveClusterRouteDisplay,
  getOrCreateClusterViewerSeed,
} from "./cluster_failover.js";
import { createP2pViewerClient } from "./viewer_client.js";
import {
  captureFrameRelativePath,
  navigateViewerFrame,
  ensureServiceWorkerReady,
  createShareSwBridge,
} from "./sw_bridge.js";

export const DEFAULT_SHARE_TITLE = "phx.page | Live Preview";
const REDUNDANT_TITLE_PREFIX_RE = /^phx\.page(?:\s*[|\u00b7:\-\u2013\u2014]\s*|\s+|$)/i;

const VARIANT_LABELS = Object.freeze({
  blue: "Blue",
  green: "Green",
  canary: "Canary",
  primary: "Primary",
});

const OFFLINE_COPY_BY_REASON = Object.freeze({
  "host-stopped": {
    statusLabel: "Stopped",
    title: "Sharing stopped",
    detail: "The host stopped sharing this preview.",
  },
  kicked: {
    statusLabel: "Disconnected",
    title: "Disconnected",
    detail: "The host removed this viewer session.",
  },
  timeout: {
    statusLabel: "Timed out",
    title: "Approval timed out",
    detail: "No response from the host tab.",
  },
  capacity: {
    statusLabel: "At capacity",
    title: "Preview at capacity",
    detail: "Too many viewers are connected right now.",
  },
});

export function sanitizeGuestTitle(rawTitle) {
  if (typeof rawTitle !== "string" || !rawTitle) return "";
  let clean = rawTitle
    .slice(0, 2048)
    .replace(/[\t\n\v\f\r]+/g, " ")
    .replace(/[\u0000-\u001F\u007F-\u009F\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  while (REDUNDANT_TITLE_PREFIX_RE.test(clean)) {
    clean = clean.replace(REDUNDANT_TITLE_PREFIX_RE, "").trim();
  }
  if (!clean) return "";
  return Array.from(clean).slice(0, 72).join("").trim();
}

function formatConnectionModeLabel(rawMode) {
  if (rawMode === "Relay") return "TURN Relay";
  if (rawMode === "LAN") return "LAN";
  if (rawMode === "P2P Direct") return "P2P Direct";
  return typeof rawMode === "string" && rawMode.trim() ? rawMode.trim() : "Connecting";
}

export function bootShareViewerPage() {
  const byId = (id) => document.getElementById(id);
  const hairlineBar = byId("hairline-bar");
  const statusDot = byId("status-dot");
  const statusText = byId("status-text");
  const collapseBtn = byId("collapse-btn");
  const moreBtn = byId("more-btn");
  const detailsPopover = byId("details-popover");
  const detailsClusterSection = byId("details-cluster-section");
  const clusterSlotBadge = byId("cluster-slot-badge");
  const clusterNodeLabel = byId("cluster-node-label");
  const modeBadge = byId("mode-badge");
  const rttBadge = byId("rtt-badge");
  const reloadBtn = byId("reload-btn");
  const floatingPill = byId("floating-pill");
  const pillDot = byId("pill-dot");
  const viewerFrame = byId("viewer-frame");
  const overlay = byId("overlay");
  const overlayDot = byId("overlay-dot");
  const overlayTitle = byId("overlay-title");
  const overlayDetail = byId("overlay-detail");
  const overlayActions = byId("overlay-actions");
  const retryBtn = byId("retry-btn");
  const copyLinkBtn = byId("copy-link-btn");
  const updateBanner = byId("update-banner");
  const updateRefreshBtn = byId("update-refresh-btn");
  const updateDismissBtn = byId("update-dismiss-btn");

  const setDotClass = (el, kind) => {
    el.classList.remove("live", "connecting", "offline");
    el.classList.add(kind);
  };

  function showOverlay(kind, title, detail, showRetry = false, { showCopyLink = false } = {}) {
    setDotClass(overlayDot, kind);
    overlayTitle.textContent = title;
    overlayDetail.textContent = detail;
    if (retryBtn) retryBtn.classList.toggle("hidden", !showRetry);
    if (copyLinkBtn) copyLinkBtn.classList.toggle("hidden", !showCopyLink);
    overlayActions.classList.toggle("hidden", !showRetry && !showCopyLink);
    overlay.classList.remove("hidden");
  }

  const hideOverlay = () => overlay.classList.add("hidden");
  const resetShareTitle = () => { document.title = DEFAULT_SHARE_TITLE; };
  const applyGuestTitle = (rawTitle) => {
    const clean = sanitizeGuestTitle(rawTitle);
    document.title = clean ? `phx.page | ${clean}` : DEFAULT_SHARE_TITLE;
  };

  function updateStatusUI(kind, label) {
    setDotClass(statusDot, kind);
    setDotClass(pillDot, kind);
    statusText.textContent = label;
    if (floatingPill) {
      const tip = label ? `Show preview bar (${label})` : "Show preview bar";
      floatingPill.setAttribute("aria-label", tip);
      floatingPill.title = tip;
    }
  }

  function updateLatencyUI(rttMs) {
    if (!rttBadge) return;
    if (typeof rttMs === "number" && Number.isFinite(rttMs)) {
      rttBadge.textContent = `${rttMs} ms`;
      rttBadge.classList.remove("hidden");
    } else {
      rttBadge.textContent = "";
      rttBadge.classList.add("hidden");
    }
  }

  function updateConnectionUI(rawMode, kind = "connecting") {
    if (modeBadge) {
      modeBadge.classList.remove("direct", "relay", "offline");
      modeBadge.textContent = formatConnectionModeLabel(rawMode);
      if (kind === "direct" || kind === "relay" || kind === "offline") modeBadge.classList.add(kind);
    }
    if (kind === "connecting" || kind === "offline") updateLatencyUI(null);
  }
  const updateReloadButtonState = (isLive) => { if (reloadBtn) reloadBtn.disabled = !isLive; };

  function updateClusterRouteUI(state, variant, nodeLabel, fallbackText = "") {
    if (!detailsClusterSection) return;
    if (!isClusterMode) { detailsClusterSection.classList.add("hidden"); return; }
    detailsClusterSection.classList.remove("hidden");
    const route = resolveClusterRouteDisplay({ state, variant, nodeLabel, fallbackText });
    const cleanVariant = route.variant;
    const cleanLabel = sanitizeClusterNodeLabel(route.nodeLabel);
    if (clusterSlotBadge) {
      clusterSlotBadge.classList.remove("variant-blue", "variant-green", "variant-canary", "variant-primary");
      if (cleanVariant) {
        clusterSlotBadge.classList.add(`variant-${cleanVariant}`);
        clusterSlotBadge.textContent = VARIANT_LABELS[cleanVariant] || "";
        clusterSlotBadge.classList.remove("hidden");
      } else {
        clusterSlotBadge.textContent = "";
        clusterSlotBadge.classList.add("hidden");
      }
    }
    if (clusterNodeLabel) {
      const displayNode = cleanLabel || (!cleanVariant ? route.fallbackText : "");
      clusterNodeLabel.textContent = displayNode;
      clusterNodeLabel.title = displayNode;
      clusterNodeLabel.classList.toggle("hidden", !displayNode);
    }
  }

  // 1. Parse /c/<clusterId>, <clusterId>.<host>, /s/<roomId>, or query params and #k=...
  // Keep #k=... intact until we confirm Service Worker support so tapping
  // "Open in Safari / Browser" from an iOS/X in-app WebView preserves the key.
  const initialFullShareUrl = window.location.href;
  const runtimeCfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  const clusterShareBaseHost =
    typeof runtimeCfg.clusterShareBaseHost === "string" && runtimeCfg.clusterShareBaseHost.trim()
      ? runtimeCfg.clusterShareBaseHost.trim()
      : "phx.direct";
  const parsedLoc = parseClusterShareLocation(window.location, { clusterShareBaseHost });
  const isClusterMode = parsedLoc.mode === "cluster";
  const clusterId = isClusterMode ? parsedLoc.clusterId : "";
  const roomId = isClusterMode ? clusterId : parsedLoc.roomId;
  const requestedVariant = isClusterMode ? parsedLoc.requestedVariant : null;
  let secret = parsedLoc.viewerKey;
  const hasServiceWorker = typeof navigator !== "undefined" && "serviceWorker" in navigator;

  if (hasServiceWorker && window.location.hash) {
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch {}
  }

  // Prune stale phx_share_k_* keys for other rooms from sessionStorage on boot
  pruneShareSecretStorage(roomId);

  const secretStorageKey = roomId ? `phx_share_k_${roomId}` : null;
  if (secret && secretStorageKey) {
    try { sessionStorage.setItem(secretStorageKey, secret); } catch {}
  } else if (!secret && secretStorageKey) {
    try { secret = sessionStorage.getItem(secretStorageKey) || ""; } catch {}
  }
  const clusterViewerSeedHex = isClusterMode ? getOrCreateClusterViewerSeed(clusterId) : null;

  copyLinkBtn?.addEventListener("click", async () => {
    const shareUrlToCopy =
      initialFullShareUrl.includes("#k=") || !secret
        ? initialFullShareUrl
        : `${window.location.origin}${window.location.pathname}${window.location.search}#k=${encodeURIComponent(secret)}`;
    let copied = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(shareUrlToCopy);
        copied = true;
      }
    } catch {}
    if (!copied) {
      try {
        const ta = document.createElement("textarea");
        ta.value = shareUrlToCopy;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        ta.style.fontSize = "16px";
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch {}
    }
    if (copyLinkBtn) {
      copyLinkBtn.textContent = copied ? "Link copied" : "Copy failed";
      setTimeout(() => {
        if (copyLinkBtn) copyLinkBtn.textContent = "Copy share link";
      }, 2000);
    }
  });

  // Initialize popover state for single-tab vs cluster mode
  updateConnectionUI("Connecting", "connecting");
  updateClusterRouteUI("connecting", null, null, "Connecting...");
  updateReloadButtonState(false);

  // Details popover anchored right under the more button
  let detailsOpen = false;

  function positionDetailsPopover() {
    if (!moreBtn || !detailsPopover || !detailsOpen) return;
    const rect = moreBtn.getBoundingClientRect();
    const barBottom = hairlineBar ? hairlineBar.getBoundingClientRect().bottom : rect.bottom;
    const vw = window.innerWidth;
    const popW = detailsPopover.offsetWidth || Math.min(276, vw - 16);
    const maxRight = Math.max(8, vw - popW - 8);
    const right = Math.round(Math.max(8, Math.min(vw - rect.right, maxRight)));
    const top = Math.round(Math.max(rect.bottom, barBottom) + 6);
    detailsPopover.style.left = "auto";
    detailsPopover.style.right = `${right}px`;
    detailsPopover.style.top = `${top}px`;
  }

  function openDetailsPopover() {
    if (!moreBtn || !detailsPopover) return;
    detailsOpen = true;
    detailsPopover.classList.remove("hidden");
    moreBtn.setAttribute("aria-expanded", "true");
    positionDetailsPopover();
  }

  function closeDetailsPopover() {
    if (!detailsOpen) return;
    detailsOpen = false;
    detailsPopover?.classList.add("hidden");
    moreBtn?.setAttribute("aria-expanded", "false");
  }

  moreBtn?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (detailsOpen) closeDetailsPopover();
    else openDetailsPopover();
  });
  document.addEventListener("pointerdown", (ev) => {
    if (!detailsOpen) return;
    if (moreBtn?.contains(ev.target) || detailsPopover?.contains(ev.target)) return;
    closeDetailsPopover();
  });
  window.addEventListener("blur", () => { if (detailsOpen) closeDetailsPopover(); });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && detailsOpen) {
      closeDetailsPopover();
      moreBtn?.focus();
    }
  });
  window.addEventListener("resize", positionDetailsPopover);

  collapseBtn?.addEventListener("click", () => {
    closeDetailsPopover();
    hairlineBar?.classList.add("collapsed");
    floatingPill?.classList.remove("hidden");
  });
  floatingPill?.addEventListener("click", () => {
    hairlineBar?.classList.remove("collapsed");
    floatingPill?.classList.add("hidden");
  });

  const validIdentifier = isClusterMode
    ? Boolean(clusterId && CLUSTER_ID_RE.test(clusterId))
    : Boolean(roomId && ROOM_ID_RE.test(roomId));
  if (!validIdentifier) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    updateStatusUI("offline", "Invalid link");
    showOverlay(
      "offline",
      "Invalid share link",
      isClusterMode
        ? "This cluster share URL is missing a valid cluster identifier."
        : "This Live Share URL is missing a valid room identifier.",
      false
    );
    return;
  }

  if (!isClusterMode && !secret) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    updateStatusUI("offline", "Missing key");
    showOverlay(
      "offline",
      "Share secret missing",
      "The encryption secret (#k=...) was not found. Please reopen the full share link from the host.",
      false
    );
    return;
  }

  // 2. Service Worker availability check (distinguish in-app WebView vs plain HTTP)
  if (!hasServiceWorker) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    const isSecure =
      window.isSecureContext === true ||
      window.location.protocol === "https:" ||
      window.location.hostname === "localhost" ||
      window.location.hostname === "127.0.0.1";
    if (isSecure) {
      updateStatusUI("connecting", "Open in browser");
      showOverlay(
        "connecting",
        "Open in Safari or browser",
        "This in-app browser disables Service Workers needed for peer-to-peer previews. Tap the menu button and choose Open in Browser, or copy this link into Safari or Chrome.",
        false,
        { showCopyLink: true }
      );
    } else {
      updateStatusUI("offline", "HTTPS required");
      showOverlay(
        "offline",
        "HTTPS required",
        "Live Share needs HTTPS or localhost for Service Worker support. Open this share link over HTTPS.",
        false,
        { showCopyLink: true }
      );
    }
    return;
  }

  // 3. Dedicated viewer hostToken for multi-tab SW isolation
  const viewerHostToken =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `v_${randomHex(16)}`;
  window.__PHX_HOST_TOKEN__ = viewerHostToken;

  let activeClient = null;
  let frameBooted = false;
  let pendingFailoverReloadPath = null;
  let deniedRetryCooldownTimer = null;
  let latestUpdateEpoch = 0;
  let dismissedUpdateEpoch = 0;

  function hideUpdateBanner() {
    updateBanner?.classList.add("hidden");
  }

  function showUpdateBanner(policyEpoch = 0) {
    const ep = Number(policyEpoch) || 0;
    if (ep > 0) {
      latestUpdateEpoch = Math.max(latestUpdateEpoch, ep);
      if (ep <= dismissedUpdateEpoch) return;
    }
    if (!activeClient || activeClient.getState().state !== "live") return;
    updateBanner?.classList.remove("hidden");
  }

  updateRefreshBtn?.addEventListener("click", () => {
    hideUpdateBanner();
    if (!activeClient) return;
    if (frameBooted && pendingFailoverReloadPath === null) {
      pendingFailoverReloadPath = captureFrameRelativePath(viewerFrame);
    }
    activeClient.switchToLatestVersion?.();
  });

  updateDismissBtn?.addEventListener("click", () => {
    dismissedUpdateEpoch = Math.max(dismissedUpdateEpoch, latestUpdateEpoch || 1);
    hideUpdateBanner();
  });

  const swBridge = createShareSwBridge({
    viewerHostToken,
    viewerFrame,
    roomId,
    getActiveClient: () => activeClient,
    onGuestTitle: applyGuestTitle,
    onPreviewReload: () => {
      if (!frameBooted || pendingFailoverReloadPath !== null || activeClient?.getState?.().state !== "live") return;
      loadPreviewFrame(captureFrameRelativePath(viewerFrame), { forceReload: true });
    },
  });

  function loadPreviewFrame(pathWithQueryAndHash = "/", opts = {}) {
    if (navigateViewerFrame(viewerFrame, viewerHostToken, pathWithQueryAndHash, opts)) {
      frameBooted = true;
    }
  }

  reloadBtn?.addEventListener("click", () => {
    closeDetailsPopover();
    if (!activeClient || activeClient.getState().state !== "live") return;
    try {
      if (viewerFrame?.contentWindow) {
        viewerFrame.contentWindow.location.reload();
        return;
      }
    } catch {}
    loadPreviewFrame();
  });

  function clearDeniedRetryCooldown() {
    if (deniedRetryCooldownTimer) {
      clearTimeout(deniedRetryCooldownTimer);
      deniedRetryCooldownTimer = null;
    }
    if (retryBtn) {
      retryBtn.disabled = false;
      retryBtn.textContent = "Retry Connection";
    }
  }

  function handleClientStateChange(st) {
    updateReloadButtonState(st.state === "live");
    if (st.state !== "live") {
      hideUpdateBanner();
    }
    if (st.state === "connecting") {
      updateConnectionUI("Connecting", "connecting");
      if (isClusterMode) updateClusterRouteUI("connecting", null, null, "Connecting...");
      updateStatusUI("connecting", "Connecting...");
      showOverlay("connecting", "Connecting to Live Share", "Negotiating encrypted WebRTC DataChannel with host", false);
    } else if (st.state === "waiting_approval") {
      updateConnectionUI("Connecting", "connecting");
      if (isClusterMode) updateClusterRouteUI("connecting", null, null, "Connecting...");
      updateStatusUI("connecting", "Waiting for host...");
      showOverlay("connecting", "Waiting for host approval", "The host needs to admit you before the preview loads", false);
    } else if (st.state === "authenticating") {
      updateConnectionUI("Connecting", "connecting");
      if (isClusterMode) updateClusterRouteUI("authenticating", null, null, "Authenticating...");
      updateStatusUI("connecting", "Authenticating...");
      showOverlay("connecting", "Authenticating tunnel", "Verifying host identity and encrypted channel", false);
    } else if (st.state === "live") {
      hideUpdateBanner();
      updateStatusUI("live", "Live");
      if (st.mode) updateConnectionUI(st.mode, st.mode === "Relay" ? "relay" : "direct");
      if (typeof st.rttMs === "number" && Number.isFinite(st.rttMs)) updateLatencyUI(st.rttMs);
      if (isClusterMode) updateClusterRouteUI("live", st.variant, st.nodeLabel);
      hideOverlay();
      if (!frameBooted) {
        loadPreviewFrame("/");
      } else if (pendingFailoverReloadPath !== null) {
        const targetPath = pendingFailoverReloadPath;
        pendingFailoverReloadPath = null;
        loadPreviewFrame(targetPath, { forceReload: true });
      }
    } else if (st.state === "reconnecting") {
      resetShareTitle();
      updateConnectionUI("Connecting", "connecting");
      updateStatusUI("connecting", "Reconnecting...");
      if (isClusterMode) {
        updateClusterRouteUI("reconnecting", null, null, "Selecting node...");
        const reconnectDetail =
          st.reason === "capacity"
            ? "Finding an available tab."
            : st.reason === "no-nodes"
              ? "Trying to reconnect to the host tab."
              : "Switching to another available tab.";
        showOverlay("connecting", "Reconnecting...", reconnectDetail, false);
      }
    } else if (st.state === "denied") {
      resetShareTitle();
      updateConnectionUI("Offline", "offline");
      updateClusterRouteUI("denied", null, null, "No active node");
      updateStatusUI("offline", "Declined");
      showOverlay("offline", "Join request declined", st.error || "The host declined this join request.", true);
      if (retryBtn) {
        retryBtn.disabled = true;
        retryBtn.textContent = "Retry in 3s";
        deniedRetryCooldownTimer = setTimeout(() => {
          deniedRetryCooldownTimer = null;
          if (retryBtn) {
            retryBtn.disabled = false;
            retryBtn.textContent = "Retry Connection";
          }
        }, 3000);
      }
    } else if (st.state === "offline") {
      resetShareTitle();
      updateConnectionUI("Offline", "offline");
      updateClusterRouteUI("offline", null, null, "No active node");
      const copy = OFFLINE_COPY_BY_REASON[st.reason] || {
        statusLabel: "Offline",
        title: "Preview offline",
        detail: st.error || "The host tab is currently offline.",
      };
      updateStatusUI("offline", copy.statusLabel);
      showOverlay("offline", copy.title, copy.detail, true);
    } else if (st.state === "error") {
      resetShareTitle();
      updateConnectionUI("Offline", "offline");
      updateClusterRouteUI("error", null, null, "No active node");
      const isSecretReq = st.reason === "secret_required";
      updateStatusUI("offline", isSecretReq ? "Secret link" : "Error");
      showOverlay(
        "offline",
        isSecretReq ? "Secret link required" : "Connection failed",
        st.error || "Unable to connect to the host tab.",
        !isSecretReq
      );
    }
  }

  function connectTunnel() {
    clearDeniedRetryCooldown();
    if (activeClient) {
      const oldClient = activeClient;
      activeClient = null;
      oldClient.disconnect("Reconnecting");
    }
    frameBooted = false;
    pendingFailoverReloadPath = null;
    latestUpdateEpoch = 0;
    dismissedUpdateEpoch = 0;
    hideUpdateBanner();
    resetShareTitle();
    updateConnectionUI("Connecting", "connecting");
    updateClusterRouteUI("connecting", null, null, "Connecting...");
    updateReloadButtonState(false);
    updateStatusUI("connecting", "Connecting...");
    showOverlay("connecting", "Connecting to Live Share", "Negotiating encrypted WebRTC DataChannel with host", false);

    const client = createP2pViewerClient({
      mode: isClusterMode ? "cluster" : "room",
      clusterId: isClusterMode ? clusterId : null,
      roomId: isClusterMode ? null : roomId,
      secret,
      requestedVariant,
      viewerSeedHex: clusterViewerSeedHex,
      onClusterTarget: ({ variant, label }) => {
        if (activeClient !== client) return;
        updateClusterRouteUI(client.getState().state, variant, label);
      },
      onClusterFailover: ({ reason } = {}) => {
        if (activeClient !== client) return;
        hideUpdateBanner();
        if (frameBooted && pendingFailoverReloadPath === null) {
          pendingFailoverReloadPath = captureFrameRelativePath(viewerFrame);
        }
        updateConnectionUI("Connecting", "connecting");
        updateClusterRouteUI("reconnecting", null, null, "Selecting node...");
        updateReloadButtonState(false);
        updateStatusUI("connecting", "Reconnecting...");
        const detail =
          reason === "capacity"
            ? "Finding an available tab."
            : "Switching to another available tab.";
        showOverlay("connecting", "Reconnecting...", detail, false);
      },
      onUpdateAvailable: ({ policyEpoch } = {}) => {
        if (activeClient !== client) return;
        showUpdateBanner(policyEpoch);
      },
      onStateChange: (st) => {
        if (activeClient !== client) return;
        handleClientStateChange(st);
      },
      onStats: ({ mode, rttMs }) => {
        if (activeClient !== client) return;
        if (mode) updateConnectionUI(mode, mode === "Relay" ? "relay" : "direct");
        if (typeof rttMs === "number" && Number.isFinite(rttMs)) updateLatencyUI(rttMs);
      },
    });

    activeClient = client;
    client.connect().catch(() => {});
  }

  retryBtn?.addEventListener("click", () => { connectTunnel(); });

  window.addEventListener("pagehide", () => {
    swBridge.stop();
    activeClient?.disconnect("Viewer closed");
  });

  // 4. Boot Service Worker -> Connect WebRTC Tunnel
  (async () => {
    try {
      updateStatusUI("connecting", "Connecting...");
      showOverlay(
        "connecting",
        "Initializing preview bridge...",
        "Activating local Service Worker for Phoenix live preview.",
        false
      );
      await ensureServiceWorkerReady("/sw.js");
      swBridge.start();
      connectTunnel();
    } catch (err) {
      updateConnectionUI("Offline", "offline");
      updateClusterRouteUI("error", null, null, "No active node");
      updateReloadButtonState(false);
      updateStatusUI("offline", "Error");
      showOverlay("offline", "Service Worker error", String(err?.message || err), false);
    }
  })();
}
