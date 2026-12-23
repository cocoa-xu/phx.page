// ============================================================================
// Guest BEAM Bootstrap, Per-Peer Prepare/Connect, and Lightweight Tidewave RPC
// ============================================================================
// Manages guest BEAM distributed node startup, VirtualEpmd registration,
// stale beamBootstrapped recovery after Phoenix restarts, disconnect_peer,
// and leave_cluster. Tidewave eval is injected via constructor options.

import { derivePairErlangCookie } from "./crypto_identity.js";
import {
  BEAM_ROLES,
  ERLANG_DIST_PORT,
  MESH_MSG_BEAM_READY,
  MESH_RECONNECT_DELAYS_MS,
  PAIR_COOKIE_RE,
  TIDEWAVE_RPC_TIMEOUT_MS,
  VALID_MESH_ROLES,
  erlNodeFullName,
  erlNodeShortName,
} from "./mesh_codec.js";
import { buildGuestMeshBootstrapElixir } from "./beam_elixir_templates.js";
import { listenGuestVsock } from "./mesh_relay_bridge.js";

class ElixirToolError extends Error {
  constructor(message) {
    super(message);
    this.name = "ElixirToolError";
  }
}

export function createLightTidewaveEval({
  endpoint = "/__vm/4000/tidewave/mcp",
  fetchImpl = null,
  timeoutMs = TIDEWAVE_RPC_TIMEOUT_MS,
} = {}) {
  const doFetch =
    fetchImpl || (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null);
  let initialized = false;
  let initPromise = null;
  let sessionId = null;
  let reqId = 1;

  async function rpc(method, params = {}) {
    if (!doFetch) throw new Error("fetch is unavailable for Tidewave eval");
    const headers = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
    };
    if (sessionId) headers["Mcp-Session-Id"] = sessionId;

    const ac = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    if (ac && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      timer = setTimeout(() => {
        try { ac.abort(); } catch {}
      }, timeoutMs);
      timer.unref?.();
    }

    try {
      const res = await doFetch(endpoint, {
        method: "POST",
        headers,
        redirect: "error",
        ...(ac ? { signal: ac.signal } : {}),
        body: JSON.stringify({ jsonrpc: "2.0", id: reqId++, method, params }),
      });
      const sid = res.headers?.get?.("mcp-session-id");
      if (sid) sessionId = sid;
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`Tidewave HTTP ${res.status}`);
      }
      const trimmed = text.trim();
      if (trimmed.startsWith("{")) {
        const json = JSON.parse(trimmed);
        if (json.error) throw new Error(json.error.message || "Tidewave RPC error");
        return json.result;
      }
      const lines = trimmed.split("\n").filter((l) => l.startsWith("data:"));
      if (lines.length) {
        const json = JSON.parse(lines[lines.length - 1].slice(5).trim());
        if (json.error) throw new Error(json.error.message || "Tidewave RPC error");
        return json.result;
      }
      return { raw: trimmed };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  function unwrapToolResult(res) {
    const firstText =
      Array.isArray(res?.content) && typeof res.content[0]?.text === "string"
        ? res.content[0].text
        : "";
    if (res && res.isError) {
      throw new ElixirToolError(firstText || "Tidewave project_eval error");
    }
    if (/^"?\*\* \(([A-Za-z0-9_.]+Error|exit|throw)\)/.test(firstText.trim())) {
      throw new ElixirToolError(firstText.slice(0, 320));
    }
    return res;
  }

  async function ensureInitialized() {
    if (initialized) return;
    if (initPromise) return initPromise;
    initPromise = rpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "phx.page-mesh", version: "0.1.0" },
    })
      .then(() => {
        initialized = true;
      })
      .finally(() => {
        initPromise = null;
      });
    return initPromise;
  }

  async function evalElixir(code) {
    await ensureInitialized();
    try {
      return unwrapToolResult(
        await rpc("tools/call", { name: "project_eval", arguments: { code } })
      );
    } catch (err) {
      // Never wipe shared session or double-run Elixir on application-level tool errors
      if (err instanceof ElixirToolError || /^"?\*\* \(/.test(String(err?.message || "").trim())) {
        throw err;
      }
      initialized = false;
      sessionId = null;
      await ensureInitialized();
      return unwrapToolResult(
        await rpc("tools/call", { name: "project_eval", arguments: { code } })
      );
    }
  }

  function reset() {
    initialized = false;
    initPromise = null;
    sessionId = null;
  }

  return { evalElixir, reset };
}

export function extractEvalText(res) {
  if (typeof res === "string") return res;
  if (Array.isArray(res?.content) && typeof res.content[0]?.text === "string") {
    return res.content[0].text;
  }
  return JSON.stringify(res || "");
}

export function isBeamBootstrapStaleError(textOrErr) {
  const msg = String(textOrErr?.message || textOrErr || "");
  return (
    msg.includes("PhxPage.ClusterMesh") ||
    msg.includes("UndefinedFunctionError") ||
    msg.includes("is not available") ||
    msg.includes("HTTP 502") ||
    msg.includes("HTTP 503") ||
    msg.includes(":terminating")
  );
}

export function createBeamBootstrapController({
  tidewaveEval = null,
  hasCustomEval = false,
  getVm = null,
  getState,
  getPeer,
  getPeers,
  relayBridge,
  enqueuePeerBeamOp,
  sendMeshControlFrame,
  emitMeshState,
  log,
  reconnectDelaysMs = MESH_RECONNECT_DELAYS_MS,
  deferBeamBootstrap = false,
}) {
  const runElixir = (code) => tidewaveEval.evalElixir(code);

  let beamBootstrapped = false;
  let beamBootstrapTouched = false;
  let activeDeferBeamBootstrap = Boolean(deferBeamBootstrap);
  let lastBootstrapShortName = "";
  let beamBootstrapPromise = null;
  let beamRetryTimer = null;
  let beamRetryAttempt = 0;
  let localErlNode = "";

  function isBeamReady() {
    return beamBootstrapped;
  }

  function getLocalErlNode() {
    return localErlNode;
  }

  function scheduleBeamBootstrapRetry() {
    const { active, meshGen } = getState();
    if (!active || beamBootstrapped || beamRetryTimer || beamRetryAttempt >= 8) return;
    const myGen = meshGen;
    const delay =
      reconnectDelaysMs[Math.min(beamRetryAttempt, reconnectDelaysMs.length - 1)] || 3000;
    beamRetryAttempt += 1;
    beamRetryTimer = setTimeout(() => {
      beamRetryTimer = null;
      const st = getState();
      if (myGen !== st.meshGen || !st.active || beamBootstrapped) return;
      void ensureGuestBeamBootstrapped().then((ok) => {
        const cur = getState();
        if (!ok || myGen !== cur.meshGen || !cur.active) return;
        for (const peer of getPeers().values()) {
          if (!peer.closed && peer.pqcState === "pqc_ready" && !peer.localBeamReady) {
            triggerPrepareBeamForPeer(peer);
          }
        }
      });
    }, delay);
    beamRetryTimer.unref?.();
  }

  async function ensureGuestBeamBootstrapped() {
    const { active, meshGen, myNodeId, myRole } = getState();
    if (!active || !myNodeId) return false;
    if (!BEAM_ROLES.has(myRole)) return false;
    if (beamBootstrapped) return true;
    if (beamBootstrapPromise) return beamBootstrapPromise;

    const vm = typeof getVm === "function" ? getVm() : null;
    if (!vm && !hasCustomEval) {
      scheduleBeamBootstrapRetry();
      return false;
    }

    const myGen = meshGen;
    const nodeIdSnapshot = myNodeId;
    let myPromise = null;
    myPromise = (async () => {
      try {
        const code = buildGuestMeshBootstrapElixir(nodeIdSnapshot, myRole);
        beamBootstrapTouched = true;
        lastBootstrapShortName = erlNodeShortName(nodeIdSnapshot);
        const bootRes = await runElixir(code);
        const cur = getState();
        if (myGen !== cur.meshGen || !cur.active) return false;
        const expectedNode = erlNodeFullName(nodeIdSnapshot);
        const bootTxt = extractEvalText(bootRes);
        if (bootTxt.includes("** (")) {
          throw new Error(bootTxt.slice(0, 240));
        }
        if (
          bootRes !== undefined &&
          bootRes !== null &&
          !(typeof bootRes === "object" && Object.keys(bootRes).length === 0) &&
          !bootTxt.includes(`MESH_BOOT_OK:${expectedNode}`) &&
          !bootTxt.includes("ok")
        ) {
          throw new Error(`Unexpected BEAM bootstrap reply (${bootTxt.slice(0, 180)})`);
        }
        beamBootstrapped = true;
        beamRetryAttempt = 0;
        if (beamRetryTimer) {
          clearTimeout(beamRetryTimer);
          beamRetryTimer = null;
        }
        localErlNode = expectedNode;
        log(`[cluster-mesh] Distributed BEAM ready as ${localErlNode}`);
        emitMeshState();
        return true;
      } catch (err) {
        log(`[cluster-mesh] Guest BEAM bootstrap deferred (${err?.message || err})`);
        scheduleBeamBootstrapRetry();
        return false;
      } finally {
        if (myPromise && beamBootstrapPromise === myPromise) {
          beamBootstrapPromise = null;
        }
      }
    })();
    beamBootstrapPromise = myPromise;
    return myPromise;
  }

  function triggerPrepareBeamForPeer(peer) {
    if (!peer || peer.closed || getPeer(peer.nodeId) !== peer) return;
    if (peer.preparingBeam || peer.localBeamReady) return;
    void prepareLocalBeamForPeer(peer).catch((err) => {
      if (peer.closed || getPeer(peer.nodeId) !== peer) return;
      log(`[cluster-mesh] Failed preparing BEAM link for ${peer.nodeId} (${err?.message || err})`);
      if (peer.prepareAttempt < 4) {
        const delay =
          reconnectDelaysMs[Math.min(peer.prepareAttempt, reconnectDelaysMs.length - 1)] || 2000;
        peer.prepareAttempt += 1;
        const myGen = getState().meshGen;
        if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
        peer.beamConnectTimer = setTimeout(() => {
          peer.beamConnectTimer = null;
          if (myGen !== getState().meshGen || peer.closed || getPeer(peer.nodeId) !== peer) return;
          triggerPrepareBeamForPeer(peer);
        }, delay);
        peer.beamConnectTimer.unref?.();
      }
    });
  }

  async function prepareLocalBeamForPeer(peer) {
    const { myRole } = getState();
    if (peer.closed || !peer.session || peer.preparingBeam || getPeer(peer.nodeId) !== peer) return;
    if (!BEAM_ROLES.has(myRole) || !BEAM_ROLES.has(peer.session.peerCert?.role)) {
      return;
    }
    peer.preparingBeam = true;
    try {
      const okBoot = await ensureGuestBeamBootstrapped();
      if (!okBoot || peer.closed || getPeer(peer.nodeId) !== peer) return;

      const pairCookie = derivePairErlangCookie(peer.session);
      if (!PAIR_COOKIE_RE.test(pairCookie)) {
        throw new Error("Derived Erlang pair cookie failed format check");
      }
      peer.pairCookie = pairCookie;

      const relayPort = relayBridge.allocateRelayPort(peer.nodeId);
      if (!relayPort) {
        log(`[cluster-mesh] No free relay ports for peer ${peer.nodeId}`);
        return;
      }
      peer.relayPort = relayPort;

      const vm = typeof getVm === "function" ? getVm() : null;
      if (vm) {
        try { peer.vsockListener?.close?.(); } catch {}
        const listener = listenGuestVsock(vm, relayPort, (conn) =>
          relayBridge.handleOutboundVsockStream(peer, ERLANG_DIST_PORT, conn)
        );
        if (listener) {
          peer.vsockListener = listener;
        }
        await relayBridge.startGuestVsockRelay(vm, relayPort);
      }
      if (peer.closed || getPeer(peer.nodeId) !== peer) return;

      const peerShort = erlNodeShortName(peer.nodeId);
      const rawPeerRole = peer.session?.peerCert?.role;
      const safePeerRole = VALID_MESH_ROLES.has(rawPeerRole) ? rawPeerRole : "web";
      await enqueuePeerBeamOp(peer.nodeId, async () => {
        if (peer.closed || getPeer(peer.nodeId) !== peer) return;
        let prepRes;
        try {
          prepRes = await runElixir(
            `PhxPage.ClusterMesh.prepare_peer("${peerShort}", ${relayPort}, "${pairCookie}", "${safePeerRole}")`
          );
        } catch (err) {
          if (isBeamBootstrapStaleError(err)) {
            beamBootstrapped = false;
            localErlNode = "";
          }
          throw err;
        }
        const prepTxt = extractEvalText(prepRes);
        if (prepTxt.includes("** (")) {
          if (isBeamBootstrapStaleError(prepTxt)) {
            beamBootstrapped = false;
            localErlNode = "";
          }
          throw new Error(prepTxt.slice(0, 240));
        }
      });
      if (peer.closed || getPeer(peer.nodeId) !== peer) return;

      peer.localBeamReady = true;
      peer.prepareAttempt = 0;
      sendMeshControlFrame(peer, MESH_MSG_BEAM_READY, 0, ERLANG_DIST_PORT, null);
      void maybeConnectBeamNodes(peer);
    } finally {
      peer.preparingBeam = false;
    }
  }

  function scheduleBeamConnectRetry(peer, delayMs) {
    if (peer.closed || getPeer(peer.nodeId) !== peer || peer.beamLinked) return;
    if (peer.beamConnectAttempt >= 4) return;
    peer.beamConnectAttempt += 1;
    const myGen = getState().meshGen;
    if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
    peer.beamConnectTimer = setTimeout(() => {
      peer.beamConnectTimer = null;
      if (
        myGen !== getState().meshGen ||
        peer.closed ||
        getPeer(peer.nodeId) !== peer ||
        peer.beamLinked
      ) {
        return;
      }
      peer.beamConnectInFlight = false;
      void maybeConnectBeamNodes(peer);
    }, delayMs);
    peer.beamConnectTimer.unref?.();
  }

  async function maybeConnectBeamNodes(peer) {
    if (
      peer.closed ||
      getPeer(peer.nodeId) !== peer ||
      !peer.localBeamReady ||
      !peer.remoteBeamReady ||
      peer.beamLinked ||
      peer.beamConnectInFlight
    ) {
      return;
    }
    peer.beamConnectInFlight = true;
    const peerShort = erlNodeShortName(peer.nodeId);

    if (peer.isInitiator) {
      try {
        const res = await runElixir(`PhxPage.ClusterMesh.connect_peer("${peerShort}")`);
        if (peer.closed || getPeer(peer.nodeId) !== peer) return;
        const txt = extractEvalText(res);
        const linked = txt.includes(`MESH_LINKED:${peerShort}`);
        peer.beamLinked = linked;
        if (linked) {
          peer.pqcState = "beam_linked";
          peer.beamConnectAttempt = 0;
          log(`[cluster-mesh] Erlang Node.connect linked with ${erlNodeFullName(peer.nodeId)}`);
          emitMeshState();
        } else {
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 800 * (peer.beamConnectAttempt + 1));
        }
      } catch (err) {
        if (peer.closed || getPeer(peer.nodeId) !== peer) return;
        peer.beamConnectInFlight = false;
        log(`[cluster-mesh] Erlang Node.connect error (${err?.message || err})`);
        scheduleBeamConnectRetry(peer, 1200 * (peer.beamConnectAttempt + 1));
      }
    } else {
      const myGen = getState().meshGen;
      if (peer.beamConnectTimer) clearTimeout(peer.beamConnectTimer);
      peer.beamConnectTimer = setTimeout(async () => {
        peer.beamConnectTimer = null;
        if (myGen !== getState().meshGen || peer.closed || getPeer(peer.nodeId) !== peer) return;
        try {
          const st = await runElixir(`PhxPage.ClusterMesh.status()`);
          if (myGen !== getState().meshGen || peer.closed || getPeer(peer.nodeId) !== peer) return;
          const txt = extractEvalText(st);
          if (txt.includes(`${peerShort}@127.0.0.1`)) {
            peer.beamLinked = true;
            peer.pqcState = "beam_linked";
            peer.beamConnectAttempt = 0;
            log(`[cluster-mesh] Erlang node ${erlNodeFullName(peer.nodeId)} joined BEAM cluster`);
            emitMeshState();
            return;
          }
          const res2 = await runElixir(`PhxPage.ClusterMesh.connect_peer("${peerShort}")`);
          if (myGen !== getState().meshGen || peer.closed || getPeer(peer.nodeId) !== peer) return;
          const txt2 = extractEvalText(res2);
          if (txt2.includes(`MESH_LINKED:${peerShort}`)) {
            peer.beamLinked = true;
            peer.pqcState = "beam_linked";
            peer.beamConnectAttempt = 0;
            log(`[cluster-mesh] Erlang Node.connect linked with ${erlNodeFullName(peer.nodeId)}`);
            emitMeshState();
            return;
          }
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 1000 * (peer.beamConnectAttempt + 1));
        } catch {
          if (myGen !== getState().meshGen || peer.closed || getPeer(peer.nodeId) !== peer) return;
          peer.beamConnectInFlight = false;
          scheduleBeamConnectRetry(peer, 1500 * (peer.beamConnectAttempt + 1));
        }
      }, 650);
      peer.beamConnectTimer.unref?.();
    }
  }

  function handleBeamReadyMsg(peer) {
    peer.remoteBeamReady = true;
    // If remote rebootstrapped its guest BEAM (e.g., Phoenix reload), allow re-connecting
    if (peer.beamLinked) {
      peer.beamLinked = false;
      peer.pqcState = "pqc_ready";
      emitMeshState();
    }
    peer.beamConnectInFlight = false;
    peer.beamConnectAttempt = 0;
    void maybeConnectBeamNodes(peer);
  }

  function disconnectPeer(peerNodeId) {
    if (!beamBootstrapped) return;
    try {
      const peerShort = erlNodeShortName(peerNodeId);
      void enqueuePeerBeamOp(peerNodeId, async () => {
        await runElixir(`PhxPage.ClusterMesh.disconnect_peer("${peerShort}")`).catch(() => {});
      });
    } catch {}
  }

  async function rebootstrapGuestBeam({ onBeforeRebootstrap = null } = {}) {
    const { active, myNodeId } = getState();
    if (!active || !myNodeId) return;
    tidewaveEval?.reset?.();
    beamBootstrapped = false;
    beamBootstrapPromise = null;
    beamRetryAttempt = 0;
    if (beamRetryTimer) {
      clearTimeout(beamRetryTimer);
      beamRetryTimer = null;
    }
    onBeforeRebootstrap?.();
    const hasActivePeers = Array.from(getPeers().values()).some(
      (peer) => !peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")
    );
    if (activeDeferBeamBootstrap && !hasActivePeers) {
      return;
    }
    const ok = await ensureGuestBeamBootstrapped();
    if (!ok) return;
    for (const peer of getPeers().values()) {
      if (!peer.closed && (peer.pqcState === "pqc_ready" || peer.pqcState === "beam_linked")) {
        peer.localBeamReady = false;
        peer.beamConnectInFlight = false;
        peer.beamConnectAttempt = 0;
        peer.beamLinked = false;
        peer.pqcState = "pqc_ready";
        triggerPrepareBeamForPeer(peer);
      }
    }
  }

  function resetForStart({ startDeferBeamBootstrap = undefined } = {}) {
    activeDeferBeamBootstrap =
      startDeferBeamBootstrap !== undefined
        ? Boolean(startDeferBeamBootstrap)
        : Boolean(deferBeamBootstrap);
    beamBootstrapped = false;
    localErlNode = "";
    return activeDeferBeamBootstrap;
  }

  function beginStop(myNodeId) {
    return {
      wasBootstrapped: beamBootstrapped,
      wasBootstrapTouched: beamBootstrapTouched,
      prevBootstrap: beamBootstrapPromise,
      prevShortName: myNodeId ? erlNodeShortName(myNodeId) : lastBootstrapShortName,
    };
  }

  function finishStop({ clearPrimary, stopStartGen, getStartGen, prevPeerQueues, snapshot }) {
    beamBootstrapped = false;
    beamBootstrapPromise = null;
    beamRetryAttempt = 0;
    if (beamRetryTimer) {
      clearTimeout(beamRetryTimer);
      beamRetryTimer = null;
    }
    localErlNode = "";
    if (clearPrimary && (snapshot.wasBootstrapped || snapshot.wasBootstrapTouched)) {
      beamBootstrapTouched = false;
      lastBootstrapShortName = "";
      const waitables = [
        ...prevPeerQueues,
        ...(snapshot.prevBootstrap ? [snapshot.prevBootstrap] : []),
      ];
      void Promise.allSettled(waitables).then(() => {
        if (stopStartGen !== getStartGen()) return;
        return runElixir(
          `if Code.ensure_loaded?(PhxPage.ClusterMesh), do: PhxPage.ClusterMesh.leave_cluster("${snapshot.prevShortName}")`
        ).catch(() => {});
      });
    }
    tidewaveEval?.reset?.();
  }

  return {
    isBeamReady,
    getLocalErlNode,
    ensureGuestBeamBootstrapped,
    triggerPrepareBeamForPeer,
    prepareLocalBeamForPeer,
    maybeConnectBeamNodes,
    handleBeamReadyMsg,
    disconnectPeer,
    rebootstrapGuestBeam,
    resetForStart,
    beginStop,
    finishStop,
  };
}
