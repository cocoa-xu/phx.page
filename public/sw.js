// ============================================================================
// Multi-port Service Worker for Phoenix Browser PoC
// Routes:
//   /?__vm=4000   -> VM port 4000 (tags iframe clientId -> 4000, path stays "/")
//   /?__vm=4007   -> VM port 4007 (tags iframe clientId -> 4007, path stays "/")
//   /__vm/:port/* -> VM port :port directly (e.g., /__vm/4000/tidewave/mcp)
//   All subresources & navigations from a tagged iframe inherit its VM port,
//   so BOTH an unmodified "/" Phoenix app AND LiveDebugger coexist cleanly on
//   the exact same origin (enabling full same-origin DOM inspection!).
// ============================================================================

const hostClientIds = new Set(); // active top-level IDE host clientIds (multi-tab safe)
const clientToPort = new Map(); // guest clientId -> 4000 | 4007
const clientToHost = new Map(); // guest clientId -> owning host IDE clientId (multi-tab isolation)
const hostTokenToClientId = new Map(); // hostToken -> host IDE clientId (SW restart multi-tab recovery)
const debuggerTokenToClientId = new Map(); // private debuggerToken -> host IDE clientId (strict port 4007 capability)
const pendingPortProbes = new Map(); // clientId -> in-flight probe Promise
const pendingHandoffRequesters = new Map(); // requesterId -> { clientId, ts }
const HANDOFF_REQUESTER_TTL_MS = 60_000;
const HANDOFF_REQUESTER_MAX = 32;
let opfsOwnerClientId = null; // authoritative live IDE shell host clientId owning OPFS
let lastPruneAt = 0;

const ALLOWED_PORTS = new Set([4000, 4007]);
const ALLOWED_PROXY_PORTS = new Set([4000, 4007, 9222]);
const MAX_PROXY_REQUEST_BODY_BYTES = 16 * 1024 * 1024;
const WS_PROTO_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;

function isValidWsPath(p) {
  return typeof p === "string" && /^\/[\x21-\x7e]*$/.test(p);
}

function validateWsProtocols(protocols) {
  if (protocols == null) return [];
  if (!Array.isArray(protocols)) return null;
  const out = [];
  for (const p of protocols) {
    if (typeof p !== "string" || !WS_PROTO_RE.test(p)) return null;
    out.push(p);
  }
  return out;
}

function rejectWsPort(port, code, reason) {
  try {
    port.postMessage({ type: "close", code, reason, wasClean: false });
    port.close();
  } catch {}
}

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    self.clients.claim().then(() => pruneStaleClients(true))
  );
});

function prunePendingHandoffRequesters(liveIds = null) {
  const now = Date.now();
  for (const [reqId, entry] of Array.from(pendingHandoffRequesters.entries())) {
    if (
      !entry ||
      now - entry.ts > HANDOFF_REQUESTER_TTL_MS ||
      (liveIds && !liveIds.has(entry.clientId))
    ) {
      pendingHandoffRequesters.delete(reqId);
    }
  }
  while (pendingHandoffRequesters.size > HANDOFF_REQUESTER_MAX) {
    const oldestKey = pendingHandoffRequesters.keys().next().value;
    if (oldestKey === undefined) break;
    pendingHandoffRequesters.delete(oldestKey);
  }
}

function pruneMapsAgainstLiveIds(liveIds) {
  for (const id of Array.from(clientToPort.keys())) {
    if (!liveIds.has(id)) clientToPort.delete(id);
  }
  for (const id of Array.from(hostClientIds)) {
    if (!liveIds.has(id)) hostClientIds.delete(id);
  }
  for (const [cid, hid] of Array.from(clientToHost.entries())) {
    if (!liveIds.has(cid) || !liveIds.has(hid)) clientToHost.delete(cid);
  }
  for (const [tok, hid] of Array.from(hostTokenToClientId.entries())) {
    if (!liveIds.has(hid)) hostTokenToClientId.delete(tok);
  }
  for (const [tok, hid] of Array.from(debuggerTokenToClientId.entries())) {
    if (!liveIds.has(hid)) debuggerTokenToClientId.delete(tok);
  }
  if (opfsOwnerClientId && !liveIds.has(opfsOwnerClientId)) {
    opfsOwnerClientId = null;
  }
  prunePendingHandoffRequesters(liveIds);
}

function schedulePrune(event) {
  if (event && typeof event.waitUntil === "function") {
    event.waitUntil(pruneStaleClients());
  } else {
    void pruneStaleClients();
  }
}

async function pruneStaleClients(force = false) {
  if (
    clientToPort.size === 0 &&
    hostClientIds.size === 0 &&
    clientToHost.size === 0 &&
    hostTokenToClientId.size === 0 &&
    debuggerTokenToClientId.size === 0 &&
    pendingHandoffRequesters.size === 0 &&
    !opfsOwnerClientId
  ) {
    return;
  }
  const now = Date.now();
  if (
    !force &&
    now - lastPruneAt < 10000 &&
    clientToPort.size < 32 &&
    clientToHost.size < 32 &&
    hostClientIds.size < 16
  ) {
    return;
  }
  lastPruneAt = now;
  try {
    const live = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const liveIds = new Set(live.map((c) => c.id));
    pruneMapsAgainstLiveIds(liveIds);
  } catch {}
}

const HOST_SHELL_EXACT_PATHS = new Set(["/", "/ide.html", "/index.html", "/share", "/share.html"]);
const IDE_SHELL_EXACT_PATHS = new Set(["/", "/ide.html", "/index.html"]);
const PLUG_DEBUGGER_ACTION_PATH = "/__plug__/debugger/action";
const SHARE_ROOM_HOST_RE = /^\/s\/[A-Za-z0-9_-]{12,64}\/?$/;
const SHARE_CLUSTER_HOST_RE = /^\/c\/[a-z2-7]{26}\/?$/;
const CLUSTER_SUBDOMAIN_LABEL_RE = /^[a-z2-7]{26}$/;

function isClusterSubdomainHostname(hostname) {
  const labels = String(hostname || "").trim().toLowerCase().split(".");
  return (
    (labels.length === 3 || (labels.length === 2 && labels[1] === "localhost")) &&
    CLUSTER_SUBDOMAIN_LABEL_RE.test(labels[0])
  );
}

function isRootPathNormalized(rawPathname) {
  const collapsed = String(rawPathname || "")
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/");
  const segs = collapsed
    .split("/")
    .filter(Boolean)
    .map((seg) => seg.split(";")[0])
    .filter(Boolean);
  const resolved = [];
  for (const seg of segs) {
    if (seg === ".") continue;
    if (seg === "..") {
      resolved.pop();
      continue;
    }
    resolved.push(seg);
  }
  return resolved.length === 0;
}

function isRootShellPath(rawPathname, { failClosed = true } = {}) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  if (isRootPathNormalized(raw)) return true;
  let current = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return failClosed;
    }
    if (isRootPathNormalized(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return failClosed;
    } catch {
      return failClosed;
    }
  }
  return false;
}

function nestedRootShellForbiddenResponse() {
  return new Response("Forbidden (Host shell path cannot load in nested frame)", {
    status: 403,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cross-Origin-Resource-Policy": "same-origin",
    },
  });
}

function matchesShareShellNormalized(rawPathname, { caseInsensitive = false } = {}) {
  const collapsed = String(rawPathname || "")
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/");
  const segs = collapsed
    .split("/")
    .filter(Boolean)
    .map((seg) => seg.split(";")[0]);
  const pathname = segs.length > 0 ? `/${segs.join("/")}` : "/";
  const target = caseInsensitive ? pathname.toLowerCase() : pathname;
  return SHARE_ROOM_HOST_RE.test(target) || SHARE_CLUSTER_HOST_RE.test(target);
}

function isShareShellPath(rawPathname, { failClosed = false } = {}) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  if (matchesShareShellNormalized(raw, { caseInsensitive: failClosed })) return true;
  let current = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return failClosed;
    }
    if (matchesShareShellNormalized(next, { caseInsensitive: failClosed })) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return failClosed;
    } catch {
      return failClosed;
    }
  }
  return false;
}
const OPFS_HANDOFF_RELAY_TYPES = new Set([
  "phx-opfs-handoff-ack",
  "phx-opfs-handoff-busy",
  "phx-opfs-handoff-ready",
]);

function isTopLevelWindowFrameType(ft) {
  return ft === "top-level" || ft === "auxiliary";
}

function isEligibleHostClient(client) {
  if (!client || !client.id) return false;
  if (client.type !== "window") return false;
  if (!isTopLevelWindowFrameType(client.frameType)) return false;
  if (clientToPort.has(client.id) || clientToHost.has(client.id)) return false;
  if (typeof client.url !== "string" || !client.url) return false;
  let parsed;
  try {
    parsed = new URL(client.url);
  } catch {
    return false;
  }
  if (parsed.origin !== self.location.origin) return false;
  if (parsed.searchParams.has("__vm")) return false;
  if (parsed.searchParams.has("__dbg")) return false;
  if (parsed.pathname.startsWith("/__vm/")) return false;
  return (
    HOST_SHELL_EXACT_PATHS.has(parsed.pathname) ||
    isShareShellPath(parsed.pathname)
  );
}

function isIdeShellHostClient(client) {
  if (!isEligibleHostClient(client)) return false;
  if (client.type !== "window") return false;
  if (!isTopLevelWindowFrameType(client.frameType)) return false;
  let parsed;
  try {
    parsed = new URL(client.url);
  } catch {
    return false;
  }
  if (parsed.origin !== self.location.origin) return false;
  if (isClusterSubdomainHostname(parsed.hostname)) return false;
  if (parsed.searchParams.has("__vm")) return false;
  if (parsed.searchParams.has("__dbg")) return false;
  if (parsed.pathname.startsWith("/__vm/")) return false;
  return IDE_SHELL_EXACT_PATHS.has(parsed.pathname);
}

async function setHostTokenMapping(hostToken, clientId) {
  if (typeof hostToken !== "string" || !SAFE_TOKEN_RE.test(hostToken) || !clientId) return false;
  const existing = hostTokenToClientId.get(hostToken);
  if (existing && existing !== clientId) {
    // Refuse to overwrite an existing mapping belonging to a different still-live client
    try {
      const liveExisting = await self.clients.get(existing);
      if (liveExisting) {
        return false;
      }
    } catch {
      return false;
    }
    hostClientIds.delete(existing);
    const current = hostTokenToClientId.get(hostToken);
    if (current && current !== clientId && current !== existing) {
      return false;
    }
  }
  for (const [tok, hid] of Array.from(hostTokenToClientId.entries())) {
    if (hid === clientId && tok !== hostToken) {
      hostTokenToClientId.delete(tok);
    }
  }
  hostTokenToClientId.set(hostToken, clientId);
  return true;
}

async function setDebuggerTokenMapping(debuggerToken, clientId) {
  if (typeof debuggerToken !== "string" || !SAFE_TOKEN_RE.test(debuggerToken) || !clientId) {
    return false;
  }
  const existing = debuggerTokenToClientId.get(debuggerToken);
  if (existing && existing !== clientId) {
    // Refuse to overwrite an existing mapping belonging to a different still-live client
    try {
      const liveExisting = await self.clients.get(existing);
      if (liveExisting) {
        return false;
      }
    } catch {
      return false;
    }
    hostClientIds.delete(existing);
    const current = debuggerTokenToClientId.get(debuggerToken);
    if (current && current !== clientId && current !== existing) {
      return false;
    }
  }
  for (const [tok, hid] of Array.from(debuggerTokenToClientId.entries())) {
    if (hid === clientId && tok !== debuggerToken) {
      debuggerTokenToClientId.delete(tok);
    }
  }
  debuggerTokenToClientId.set(debuggerToken, clientId);
  return true;
}

async function setClientToHostIfUnbound(clientId, nextHostId) {
  if (!clientId || !nextHostId || hostClientIds.has(clientId)) return false;
  const existingHostId = clientToHost.get(clientId);
  if (existingHostId) {
    if (existingHostId === nextHostId) return true;
    try {
      const liveExistingHost = await self.clients.get(existingHostId);
      if (liveExistingHost) {
        return false;
      }
    } catch {
      return false;
    }
  }
  clientToHost.set(clientId, nextHostId);
  return true;
}

function isValidDebuggerTokenForHost(dbgToken, hostClientId) {
  return Boolean(
    typeof dbgToken === "string" &&
      SAFE_TOKEN_RE.test(dbgToken) &&
      hostClientId &&
      debuggerTokenToClientId.get(dbgToken) === hostClientId
  );
}

function getHostTokenForHost(hostClientId) {
  if (!hostClientId) return null;
  for (const [tok, hid] of hostTokenToClientId.entries()) {
    if (hid === hostClientId && SAFE_TOKEN_RE.test(tok)) {
      return tok;
    }
  }
  return null;
}

function getDebuggerTokenForHost(hostClientId) {
  if (!hostClientId) return null;
  for (const [tok, hid] of debuggerTokenToClientId.entries()) {
    if (hid === hostClientId && SAFE_TOKEN_RE.test(tok)) {
      return tok;
    }
  }
  return null;
}

async function bindClientToSoleHostIfUnambiguous(clientId) {
  if (!clientId || hostClientIds.has(clientId) || clientToHost.has(clientId)) return null;
  if (hostClientIds.size !== 1) return null;
  try {
    const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    const liveIds = new Set(all.map((c) => c.id));
    pruneMapsAgainstLiveIds(liveIds);
    lastPruneAt = Date.now();
    if (hostClientIds.size !== 1) return null;
    const eligible = all.filter((w) => isEligibleHostClient(w) || hostClientIds.has(w.id));
    if (eligible.length !== 1) return null;
    const onlyHostId = Array.from(hostClientIds)[0];
    if (eligible[0].id !== onlyHostId) return null;
    if (!hostClientIds.has(clientId) && !clientToHost.has(clientId)) {
      clientToHost.set(clientId, onlyHostId);
    }
    return onlyHostId;
  } catch {
    return null;
  }
}

function probeWindowForHost(win) {
  if (!isEligibleHostClient(win)) return Promise.resolve(null);
  return new Promise((resolve) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      try { mc.port1.close(); } catch {}
      try { mc.port2.close(); } catch {}
      resolve(null);
    }, 800);
    mc.port1.onmessage = async (ev) => {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      if (ev.data?.role === "host") {
        const rawToken =
          typeof ev.data.hostToken === "string" && SAFE_TOKEN_RE.test(ev.data.hostToken)
            ? ev.data.hostToken
            : null;
        let acceptedToken = null;
        if (rawToken) {
          const mapped = await setHostTokenMapping(rawToken, win.id);
          if (mapped) acceptedToken = rawToken;
        }
        const rawDbgToken =
          typeof ev.data.debuggerToken === "string" && SAFE_TOKEN_RE.test(ev.data.debuggerToken)
            ? ev.data.debuggerToken
            : null;
        let acceptedDbgToken = null;
        if (rawDbgToken) {
          const mappedDbg = await setDebuggerTokenMapping(rawDbgToken, win.id);
          if (mappedDbg) acceptedDbgToken = rawDbgToken;
        }
        resolve({ win, hostToken: acceptedToken, debuggerToken: acceptedDbgToken });
      } else {
        resolve(null);
      }
    };
    try {
      win.postMessage({ type: "phx-bridge-probe" }, [mc.port2]);
    } catch {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      try { mc.port2.close(); } catch {}
      resolve(null);
    }
  });
}

function probeClientForPort(clientId) {
  if (!clientId) return Promise.resolve(null);
  if (pendingPortProbes.has(clientId)) return pendingPortProbes.get(clientId);

  const p = (async () => {
    let client;
    try {
      client = await self.clients.get(clientId);
    } catch {
      return null;
    }
    if (!client) return null;

    return await new Promise((resolve) => {
      const mc = new MessageChannel();
      const timer = setTimeout(() => {
        try { mc.port1.close(); } catch {}
        try { mc.port2.close(); } catch {}
        resolve(null);
      }, 150);

      mc.port1.onmessage = async (ev) => {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        const data = ev.data;
        if (!data || typeof data !== "object") {
          resolve(null);
          return;
        }
        if (data.role === "guest") {
          if (isTopLevelWindowFrameType(client.frameType)) {
            resolve(null);
            return;
          }
          const targetPort = Number(data.port);
          if (ALLOWED_PORTS.has(targetPort) && !hostClientIds.has(clientId)) {
            const existingPort = clientToPort.get(clientId);
            if (existingPort && existingPort !== targetPort) {
              resolve(null);
              return;
            }
            const hostToken =
              typeof data.hostToken === "string" && SAFE_TOKEN_RE.test(data.hostToken)
                ? data.hostToken
                : null;
            if (targetPort === 4007) {
              const dbgToken =
                typeof data.debuggerToken === "string" && SAFE_TOKEN_RE.test(data.debuggerToken)
                  ? data.debuggerToken
                  : null;
              if (!dbgToken) {
                resolve(null);
                return;
              }
              let dbgHostId = debuggerTokenToClientId.get(dbgToken) || null;
              if (!dbgHostId) {
                await getHostClient(null, hostToken);
                dbgHostId = debuggerTokenToClientId.get(dbgToken) || null;
              }
              if (!dbgHostId) {
                resolve(null);
                return;
              }
              if (
                hostToken &&
                hostTokenToClientId.has(hostToken) &&
                hostTokenToClientId.get(hostToken) !== dbgHostId
              ) {
                resolve(null);
                return;
              }
              const bound = await setClientToHostIfUnbound(clientId, dbgHostId);
              if (!bound) {
                resolve(null);
                return;
              }
              clientToPort.set(clientId, 4007);
              resolve({ role: "guest", port: 4007, hostToken, debuggerToken: dbgToken });
              return;
            }
            if (hostToken && hostTokenToClientId.has(hostToken)) {
              const bound = await setClientToHostIfUnbound(clientId, hostTokenToClientId.get(hostToken));
              if (!bound) {
                resolve(null);
                return;
              }
            } else if (!hostToken && !clientToHost.has(clientId) && hostClientIds.size === 1) {
              await bindClientToSoleHostIfUnambiguous(clientId);
            }
            clientToPort.set(clientId, targetPort);
            resolve({ role: "guest", port: targetPort, hostToken });
            return;
          }
          resolve(null);
          return;
        }
        if (
          data.role === "host" &&
          isEligibleHostClient(client)
        ) {
          hostClientIds.add(clientId);
          if (typeof data.hostToken === "string" && data.hostToken) {
            await setHostTokenMapping(data.hostToken, clientId);
          }
          if (typeof data.debuggerToken === "string" && data.debuggerToken) {
            await setDebuggerTokenMapping(data.debuggerToken, clientId);
          }
          resolve({ role: "host" });
          return;
        }
        resolve(null);
      };

      try {
        client.postMessage({ type: "phx-probe-port" }, [mc.port2]);
      } catch {
        clearTimeout(timer);
        try { mc.port1.close(); } catch {}
        try { mc.port2.close(); } catch {}
        resolve(null);
      }
    });
  })().finally(() => {
    pendingPortProbes.delete(clientId);
  });

  pendingPortProbes.set(clientId, p);
  return p;
}

async function getHostClient(preferredClientId = null, preferredHostToken = null) {
  if (preferredClientId) {
    // 1. Request came directly from a top-level host tab (checked before clientToHost to prevent cross-tab hijack)
    if (hostClientIds.has(preferredClientId)) {
      if (!preferredHostToken || hostTokenToClientId.get(preferredHostToken) === preferredClientId) {
        const c = await self.clients.get(preferredClientId);
        if (c) return c;
        hostClientIds.delete(preferredClientId);
      }
    }

    // 2. Direct guest-iframe -> owning host tab mapping (prevents multi-tab cross-talk)
    const mappedHostId = clientToHost.get(preferredClientId);
    if (mappedHostId) {
      const mappedHost = await self.clients.get(mappedHostId);
      if (mappedHost) {
        hostClientIds.add(mappedHostId);
        return mappedHost;
      }
      clientToHost.delete(preferredClientId);
      hostClientIds.delete(mappedHostId);
    }

    // 3. Host token recovery (re-binds guest iframe to exact owning tab after SW idle restart)
    if (preferredHostToken && hostTokenToClientId.has(preferredHostToken)) {
      const tokHostId = hostTokenToClientId.get(preferredHostToken);
      const tokHost = await self.clients.get(tokHostId);
      if (tokHost) {
        hostClientIds.add(tokHostId);
        if (!hostClientIds.has(preferredClientId)) {
          clientToHost.set(preferredClientId, tokHostId);
        }
        return tokHost;
      }
      hostTokenToClientId.delete(preferredHostToken);
    }

    // 4. After SW idle restart, probe the requesting top-level window directly so multi-tab hosts self-heal
    if (!hostClientIds.has(preferredClientId) && !clientToPort.has(preferredClientId) && !clientToHost.has(preferredClientId)) {
      try {
        const prefWin = await self.clients.get(preferredClientId);
        if (prefWin && isEligibleHostClient(prefWin)) {
          const hit = await probeWindowForHost(prefWin);
          if (hit) {
            hostClientIds.add(hit.win.id);
            if (!preferredHostToken || hit.hostToken === preferredHostToken) {
              return hit.win;
            }
          }
        }
      } catch {}
    }
  } else if (preferredHostToken && hostTokenToClientId.has(preferredHostToken)) {
    const tokHostId = hostTokenToClientId.get(preferredHostToken);
    const tokHost = await self.clients.get(tokHostId);
    if (tokHost) {
      hostClientIds.add(tokHostId);
      return tokHost;
    }
    hostTokenToClientId.delete(preferredHostToken);
  }

  const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  // Prune stale mappings whenever we enumerate windows
  if (
    clientToPort.size > 0 ||
    hostClientIds.size > 0 ||
    clientToHost.size > 0 ||
    hostTokenToClientId.size > 0 ||
    debuggerTokenToClientId.size > 0
  ) {
    const liveIds = new Set(all.map((c) => c.id));
    pruneMapsAgainstLiveIds(liveIds);
    lastPruneAt = Date.now();
  }

  const eligible = all.filter((w) => isEligibleHostClient(w) || hostClientIds.has(w.id));
  if (eligible.length === 0) return null;

  // Fail closed when multiple eligible host tabs exist and no hostToken was supplied.
  if (!preferredHostToken && eligible.length > 1) {
    return null;
  }

  // Single unambiguous already-registered host tab fast path when no token was supplied.
  if (!preferredHostToken && eligible.length === 1 && hostClientIds.has(eligible[0].id)) {
    const soleHost = eligible[0];
    if (preferredClientId && !hostClientIds.has(preferredClientId) && clientToPort.has(preferredClientId)) {
      clientToHost.set(preferredClientId, soleHost.id);
    }
    return soleHost;
  }

  const candidates = eligible.filter((win) => isEligibleHostClient(win));
  if (candidates.length === 0) return null;

  // Probe all candidate top-level windows in parallel; record every responding host.
  // - When preferredHostToken is non-null, fail closed (return null) unless an exact token match responds.
  // - When preferredHostToken is null, wait for all probes to settle (or fail closed as soon as >1 responds)
  //   and return a host ONLY when eligible.length === 1 && respondingHosts.length === 1.
  const found = await new Promise((resolve) => {
    let remaining = candidates.length;
    let settled = false;
    const respondingHosts = [];
    for (const win of candidates) {
      probeWindowForHost(win).then((hit) => {
        if (hit) {
          hostClientIds.add(hit.win.id);
          respondingHosts.push(hit.win);
          if (preferredHostToken) {
            if (hit.hostToken === preferredHostToken && !settled) {
              settled = true;
              resolve(hit.win);
            }
          } else if (respondingHosts.length > 1 && !settled) {
            settled = true;
            resolve(null);
          }
        }
        remaining--;
        if (remaining === 0 && !settled) {
          settled = true;
          if (preferredHostToken) {
            resolve(null);
          } else {
            resolve(eligible.length === 1 && respondingHosts.length === 1 ? respondingHosts[0] : null);
          }
        }
      });
    }
  });

  if (found && preferredClientId && !hostClientIds.has(preferredClientId) && clientToPort.has(preferredClientId)) {
    clientToHost.set(preferredClientId, found.id);
  }

  return found || null;
}

self.addEventListener("message", (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "phx-claim") {
    const replyPort = event.ports && event.ports[0];
    if (!isEligibleHostClient(event.source)) {
      if (replyPort) {
        try {
          replyPort.postMessage({ ok: false, error: "Unauthorized" });
          replyPort.close();
        } catch {}
      }
      return;
    }
    const task = self.clients
      .claim()
      .then(() => {
        if (replyPort) {
          try {
            replyPort.postMessage({ ok: true });
            replyPort.close();
          } catch {}
        }
      })
      .catch((err) => {
        if (replyPort) {
          try {
            replyPort.postMessage({ ok: false, error: String(err?.message || err) });
            replyPort.close();
          } catch {}
        }
      });
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
    return;
  }
  if (msg.type === "phx-opfs-owner-claim") {
    const src = event.source;
    if (!src || !isIdeShellHostClient(src)) return;
    if (!opfsOwnerClientId || opfsOwnerClientId === src.id) {
      opfsOwnerClientId = src.id;
      schedulePrune(event);
      return;
    }
    const existingOwnerId = opfsOwnerClientId;
    const task = (async () => {
      try {
        const liveOwner = await self.clients.get(existingOwnerId);
        if (liveOwner && isIdeShellHostClient(liveOwner)) {
          return;
        }
      } catch {
        return;
      }
      if (!opfsOwnerClientId || opfsOwnerClientId === existingOwnerId) {
        opfsOwnerClientId = src.id;
      }
      await pruneStaleClients();
    })();
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    } else {
      void task;
    }
    return;
  }
  if (msg.type === "phx-opfs-owner-release") {
    const src = event.source;
    if (!src || !isIdeShellHostClient(src)) return;
    if (opfsOwnerClientId === src.id) {
      opfsOwnerClientId = null;
    }
    return;
  }
  if (msg.type === "phx-opfs-handoff-request") {
    const src = event.source;
    if (!src || !isIdeShellHostClient(src)) return;
    if (typeof msg.requesterId !== "string" || msg.requesterId.length < 1 || msg.requesterId.length > 80) {
      return;
    }
    const requesterId = msg.requesterId;
    const task = (async () => {
      prunePendingHandoffRequesters();
      const prevReq = pendingHandoffRequesters.get(requesterId);
      if (prevReq && prevReq.clientId !== src.id) {
        try {
          const livePrev = await self.clients.get(prevReq.clientId);
          if (livePrev && isIdeShellHostClient(livePrev)) {
            return;
          }
        } catch {
          return;
        }
      }
      pendingHandoffRequesters.delete(requesterId);
      pendingHandoffRequesters.set(requesterId, { clientId: src.id, ts: Date.now() });
      prunePendingHandoffRequesters();

      let liveOwner = null;
      if (opfsOwnerClientId) {
        const ownerId = opfsOwnerClientId;
        try {
          const ownerClient = await self.clients.get(ownerId);
          if (ownerClient && isIdeShellHostClient(ownerClient)) {
            liveOwner = ownerClient;
          } else if (opfsOwnerClientId === ownerId) {
            opfsOwnerClientId = null;
          }
        } catch {
          if (opfsOwnerClientId === ownerId) {
            opfsOwnerClientId = null;
          }
        }
      }

      let delivered = 0;
      if (liveOwner && liveOwner.id !== src.id) {
        try {
          liveOwner.postMessage({
            type: "phx-opfs-handoff-request",
            requesterId,
            fromClientId: src.id,
          });
          delivered += 1;
        } catch {}
      } else if (!liveOwner) {
        const all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
        for (const c of all) {
          if (c.id === src.id || !isIdeShellHostClient(c)) continue;
          try {
            c.postMessage({
              type: "phx-opfs-handoff-request",
              requesterId,
              fromClientId: src.id,
            });
            delivered += 1;
          } catch {}
        }
      }

      if (delivered === 0) {
        pendingHandoffRequesters.delete(requesterId);
        try {
          src.postMessage({
            type: "phx-opfs-handoff-no-peer",
            requesterId,
          });
        } catch {}
      }
    })();
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    } else {
      void task;
    }
    return;
  }
  if (OPFS_HANDOFF_RELAY_TYPES.has(msg.type)) {
    const src = event.source;
    if (!src || !isIdeShellHostClient(src)) return;
    if (!opfsOwnerClientId || src.id !== opfsOwnerClientId) return;
    if (typeof msg.requesterId !== "string" || msg.requesterId.length < 1 || msg.requesterId.length > 80) {
      return;
    }
    const relayType = msg.type;
    const requesterId = msg.requesterId;
    if (relayType === "phx-opfs-handoff-ready") {
      opfsOwnerClientId = null;
    }
    prunePendingHandoffRequesters();
    const pending = pendingHandoffRequesters.get(requesterId);
    if (!pending || !pending.clientId || pending.clientId === src.id) {
      return;
    }
    const requesterClientId = pending.clientId;
    if (relayType === "phx-opfs-handoff-ack") {
      pending.ts = Date.now();
    } else if (relayType === "phx-opfs-handoff-ready") {
      pendingHandoffRequesters.delete(requesterId);
    } else if (relayType === "phx-opfs-handoff-busy") {
      pendingHandoffRequesters.delete(requesterId);
    }
    const task = (async () => {
      try {
        const targetClient = await self.clients.get(requesterClientId);
        if (!targetClient || targetClient.id === src.id || !isIdeShellHostClient(targetClient)) {
          pendingHandoffRequesters.delete(requesterId);
          return;
        }
        targetClient.postMessage({
          type: relayType,
          requesterId,
          fromClientId: src.id,
        });
      } catch {}
    })();
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    } else {
      void task;
    }
    return;
  }
  if (msg.type === "phx-bridge-register") {
    const src = event.source;
    if (isEligibleHostClient(src)) {
      hostClientIds.add(src.id);
      const tasks = [pruneStaleClients()];
      if (typeof msg.hostToken === "string" && msg.hostToken) {
        tasks.push(setHostTokenMapping(msg.hostToken, src.id));
      }
      if (typeof msg.debuggerToken === "string" && msg.debuggerToken) {
        tasks.push(setDebuggerTokenMapping(msg.debuggerToken, src.id));
      }
      const done = Promise.all(tasks);
      if (typeof event.waitUntil === "function") {
        event.waitUntil(done);
      } else {
        void done;
      }
    }
    return;
  }
  if (msg.type === "phx-client-port") {
    const src = event.source;
    const targetPort = Number(msg.port);
    if (
      src &&
      src.id &&
      !isTopLevelWindowFrameType(src.frameType) &&
      ALLOWED_PORTS.has(targetPort) &&
      !hostClientIds.has(src.id)
    ) {
      const existingPort = clientToPort.get(src.id);
      if (existingPort && existingPort !== targetPort) {
        return;
      }
      const hostToken =
        typeof msg.hostToken === "string" && SAFE_TOKEN_RE.test(msg.hostToken)
          ? msg.hostToken
          : null;
      if (targetPort === 4007) {
        const dbgToken =
          typeof msg.debuggerToken === "string" && SAFE_TOKEN_RE.test(msg.debuggerToken)
            ? msg.debuggerToken
            : null;
        if (!dbgToken) {
          return;
        }
        const task = (async () => {
          let dbgHostId = debuggerTokenToClientId.get(dbgToken) || null;
          if (!dbgHostId) {
            await getHostClient(null, hostToken);
            dbgHostId = debuggerTokenToClientId.get(dbgToken) || null;
          }
          if (!dbgHostId || hostClientIds.has(src.id)) {
            return;
          }
          const curPort = clientToPort.get(src.id);
          if (curPort && curPort !== 4007) {
            return;
          }
          if (
            hostToken &&
            hostTokenToClientId.has(hostToken) &&
            hostTokenToClientId.get(hostToken) !== dbgHostId
          ) {
            return;
          }
          const bound = await setClientToHostIfUnbound(src.id, dbgHostId);
          if (!bound) {
            return;
          }
          clientToPort.set(src.id, 4007);
          await pruneStaleClients();
        })();
        if (typeof event.waitUntil === "function") {
          event.waitUntil(task);
        } else {
          void task;
        }
        return;
      }
      if (hostToken && hostTokenToClientId.has(hostToken)) {
        const nextHostId = hostTokenToClientId.get(hostToken);
        const task = (async () => {
          const bound = await setClientToHostIfUnbound(src.id, nextHostId);
          if (!bound) {
            return;
          }
          const curPort = clientToPort.get(src.id);
          if (!curPort || curPort === targetPort) {
            clientToPort.set(src.id, targetPort);
          }
          await pruneStaleClients();
        })();
        if (typeof event.waitUntil === "function") {
          event.waitUntil(task);
        } else {
          void task;
        }
      } else if (!hostToken && !clientToHost.has(src.id) && hostClientIds.size === 1) {
        clientToPort.set(src.id, targetPort);
        const task = bindClientToSoleHostIfUnambiguous(src.id);
        if (typeof event.waitUntil === "function") {
          event.waitUntil(task);
        } else {
          void task;
        }
      } else {
        clientToPort.set(src.id, targetPort);
        schedulePrune(event);
      }
    }
    return;
  }
  if (msg.type === "phx-ws-open") {
    const port = event.ports[0];
    if (!port) return;
    const task = (async () => {
      const targetPort = Number(msg.port);
      if (!ALLOWED_PROXY_PORTS.has(targetPort)) {
        rejectWsPort(port, 1008, `VM port ${targetPort} not allowed`);
        return;
      }
      const rawPath = msg.path;
      if (!isValidWsPath(rawPath)) {
        rejectWsPort(port, 1008, "Invalid WebSocket path");
        return;
      }
      const protos = validateWsProtocols(msg.protocols);
      if (protos === null) {
        rejectWsPort(port, 1008, "Invalid WebSocket protocol");
        return;
      }

      const srcId = event.source?.id || null;
      if (!srcId) {
        rejectWsPort(port, 1008, "Unauthorized WebSocket caller");
        return;
      }
      let hostToken =
        typeof msg.hostToken === "string" && SAFE_TOKEN_RE.test(msg.hostToken)
          ? msg.hostToken
          : null;
      let dbgToken =
        typeof msg.debuggerToken === "string" && SAFE_TOKEN_RE.test(msg.debuggerToken)
          ? msg.debuggerToken
          : null;
      if (
        !hostClientIds.has(srcId) &&
        ((!hostToken && !clientToHost.has(srcId)) ||
          (targetPort === 4007 && !clientToPort.has(srcId)))
      ) {
        const probed = await probeClientForPort(srcId);
        if (!hostToken && probed && probed.role === "guest" && probed.hostToken) {
          hostToken = probed.hostToken;
        }
        if (!dbgToken && probed && probed.role === "guest" && probed.debuggerToken) {
          dbgToken = probed.debuggerToken;
        }
      }
      const host = await getHostClient(srcId, hostToken);
      const isHost = Boolean(srcId && hostClientIds.has(srcId));
      const hostOnlyWs = targetPort === 9222 || isTidewavePath(rawPath);
      if (hostOnlyWs && (!isHost || !host || host.id !== srcId)) {
        rejectWsPort(port, 1008, `Host-only WebSocket endpoint rejected (port ${targetPort})`);
        return;
      }
      if (isHost && host && host.id !== srcId) {
        rejectWsPort(port, 1008, "Cross-tab host WebSocket routing rejected");
        return;
      }
      const existingPort = !isHost ? clientToPort.get(srcId) : null;
      if (!isHost && existingPort && existingPort !== targetPort) {
        rejectWsPort(port, 1008, `WebSocket port ${targetPort} does not match pinned client port ${existingPort}`);
        return;
      }
      if (targetPort === 4007) {
        const isPort4000Caller = Boolean(srcId && clientToPort.get(srcId) === 4000);
        const isAuth4007Caller = Boolean(srcId && clientToPort.get(srcId) === 4007);
        const hasValidDbgToken = isValidDebuggerTokenForHost(dbgToken, host?.id);
        if (isPort4000Caller || (!isHost && !isAuth4007Caller && !hasValidDbgToken)) {
          rejectWsPort(port, 1008, "Port 4007 WebSocket endpoint rejected");
          return;
        }
        if (
          srcId &&
          !isHost &&
          !isTopLevelWindowFrameType(event.source?.frameType) &&
          !clientToPort.has(srcId) &&
          hasValidDbgToken
        ) {
          clientToPort.set(srcId, 4007);
        }
      }
      if (!host) {
        rejectWsPort(port, 1006, "VM host not ready");
        return;
      }
      if (
        targetPort === 4000 &&
        srcId &&
        !isHost &&
        !isTopLevelWindowFrameType(event.source?.frameType) &&
        !clientToPort.has(srcId)
      ) {
        clientToPort.set(srcId, 4000);
      }
      if (srcId && !isHost && !clientToHost.has(srcId)) {
        clientToHost.set(srcId, host.id);
      }
      try {
        host.postMessage(
          { type: "phx-ws-open", port: targetPort, path: rawPath, protocols: protos },
          [port]
        );
      } catch {
        rejectWsPort(port, 1006, "Failed to forward WS to VM host");
      }
    })();
    if (typeof event.waitUntil === "function") {
      event.waitUntil(task);
    }
  }
});

function stripVmParam(url) {
  const u = new URL(url.href);
  u.searchParams.delete("__vm");
  u.searchParams.delete("__host");
  u.searchParams.delete("__dbg");
  return u.pathname + u.search;
}

function isInternalVmProxyPath(pathname) {
  const rawPath = String(pathname || "").split("?")[0].split("#")[0];
  const hasVmPrefix = (s) => {
    const norm = s.replace(/\\/g, "/").replace(/\/+/g, "/").toLowerCase();
    return norm === "/__vm" || norm.startsWith("/__vm/");
  };
  let current = rawPath;
  if (hasVmPrefix(current)) return true;
  let converged = false;
  for (let pass = 1; pass <= 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (hasVmPrefix(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return true;
    } catch {
      return true;
    }
  }
  return false;
}

function isTidewavePath(guestPath) {
  const rawPath = String(guestPath || "").split("?")[0].split("#")[0];
  const hasSeg = (s) =>
    s
      .replace(/\\/g, "/")
      .replace(/\/+/g, "/")
      .toLowerCase()
      .split("/")
      .filter(Boolean)
      .some((seg) => seg.split(";")[0] === "tidewave");

  let current = rawPath;
  if (hasSeg(current)) return true;

  let converged = false;
  for (let pass = 1; pass <= 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (hasSeg(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return true;
    }
    if (next !== current) return true;
  }

  return false;
}

function matchesStaticShellNormalized(rawPathname) {
  const collapsed = String(rawPathname || "")
    .replace(/\\/g, "/")
    .replace(/\/+/g, "/")
    .toLowerCase();
  const segs = collapsed
    .split("/")
    .filter(Boolean)
    .map((seg) => seg.split(";")[0]);
  const pathname = segs.length > 0 ? `/${segs.join("/")}` : "/";
  return (
    pathname === "/ide.html" ||
    pathname === "/index.html" ||
    pathname === "/favicon.svg" ||
    pathname === "/og-image.png" ||
    pathname === "/app.js" ||
    pathname === "/app.css" ||
    pathname === "/bridge.js" ||
    pathname === "/browser_fs.js" ||
    pathname === "/annotator.js" ||
    pathname === "/agent.js" ||
    pathname === "/ui_dropdown.js" ||
    pathname === "/dock_layout.js" ||
    pathname === "/editor_workbench.js" ||
    pathname === "/tm_highlight.js" ||
    pathname === "/live_debugger_bridge.js" ||
    pathname === "/ld_bridge.js" ||
    pathname === "/expert_lsp.js" ||
    pathname === "/cdp_client.js" ||
    pathname === "/export_import.js" ||
    pathname === "/llm_bridge.js" ||
    pathname === "/opfs_snap_cache.js" ||
    pathname === "/zstd_worker.js" ||
    pathname === "/ws_shim.js" ||
    pathname === "/sw.js" ||
    pathname === "/share" ||
    pathname === "/share.html" ||
    pathname === "/terms" ||
    pathname === "/terms.html" ||
    pathname === "/privacy" ||
    pathname === "/abuse" ||
    pathname === "/robots.txt" ||
    pathname === "/.well-known/security.txt" ||
    pathname === "/share_viewer.js" ||
    pathname === "/p2p_protocol.js" ||
    pathname === "/p2p_host.js" ||
    pathname === "/cluster_crypto.js" ||
    pathname === "/cluster_store.js" ||
    pathname === "/cluster_manager.js" ||
    pathname === "/cluster_mesh.js" ||
    pathname === "/cluster_code_sync.js" ||
    pathname === "/cluster_console.js" ||
    pathname === "/env_panel.js" ||
    pathname === "/vendor/pqc_core.min.mjs" ||
    pathname === "/qr_svg.js" ||
    pathname === "/runtime_config.js" ||
    pathname === "/terminal_panel.js" ||
    pathname === "/hex_picker.js" ||
    pathname === "/workspace_db.js" ||
    pathname === "/pkg_proxy.js" ||
    pathname === "/db_viewer.js" ||
    pathname === "/preview_nav.js" ||
    pathname.startsWith("/__phx/") ||
    pathname.startsWith("/unkernel/") ||
    pathname.startsWith("/vendor/") ||
    pathname.startsWith("/dist/") ||
    pathname.startsWith("/distros/")
  );
}

function isStaticShellPath(rawPathname, { failClosed = false } = {}) {
  const raw = String(rawPathname || "").split("?")[0].split("#")[0];
  if (matchesStaticShellNormalized(raw)) return true;
  let current = raw;
  let converged = false;
  for (let pass = 0; pass < 4; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return failClosed;
    }
    if (matchesStaticShellNormalized(next)) return true;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }
  if (!converged) {
    try {
      if (decodeURIComponent(current) !== current) return failClosed;
    } catch {
      return failClosed;
    }
  }
  return false;
}

function resolveTarget(url, event) {
  const pathname = url.pathname;
  const isTopLevelDocNav =
    event.request.mode === "navigate" && event.request.destination === "document";

  // Explicit direct VM port proxy (strictly allowlisted: 4000, 4007, 9222; EXPLICITLY blocks 4099 & all others)
  const vmMatch = /^\/__vm\/(\d+)(\/.*)?$/.exec(pathname);
  if (vmMatch) {
    if (event.request.mode === "navigate") {
      return { forbidden: true, reason: "navigation to internal VM proxy path is not allowed" };
    }
    const port = Number(vmMatch[1]);
    if (!ALLOWED_PROXY_PORTS.has(port)) {
      return { forbidden: true, reason: `VM port ${port} is not allowed` };
    }
    const guestPath = (vmMatch[2] || "/") + url.search;
    return {
      port,
      guestPath,
      tagClient: false,
      hostOnly: port === 9222 || isTidewavePath(guestPath),
      port4007Scoped: port === 4007,
    };
  }

  // Block top-level document navigations carrying ANY __vm or __dbg query parameter
  // (not just numeric 4000/4007) so no top-level IDE tab can ever load while invisible to isIdeShellHostClient
  if (isTopLevelDocNav && (url.searchParams.has("__vm") || url.searchParams.has("__dbg"))) {
    return {
      blockedTopLevel: true,
      reason: "top-level navigation to guest VM route is not allowed",
    };
  }

  // Never hijack IDE shell files, WS shim, LLM/OPFS/zstd helpers, unkernel assets, or distro images
  if (isStaticShellPath(pathname)) {
    return null;
  }

  // Explicit iframe boot parameter: /?__vm=4000 or /?__vm=4007 (with optional &__host=<token> and &__dbg=<token>)
  const rawVmParam = url.searchParams.get("__vm");
  const explicitPort = /^(4000|4007)$/.test(rawVmParam || "") ? Number(rawVmParam) : NaN;
  if (ALLOWED_PORTS.has(explicitPort)) {
    const guestPath = stripVmParam(url);
    const explicitHostToken = url.searchParams.get("__host") || null;
    const explicitDbgToken = explicitPort === 4007 ? url.searchParams.get("__dbg") || null : null;
    return {
      port: explicitPort,
      guestPath,
      tagClient: true,
      explicitVmParam: true,
      hostOnly: isTidewavePath(guestPath),
      ...(explicitHostToken ? { hostToken: explicitHostToken } : {}),
      ...(explicitDbgToken ? { debuggerToken: explicitDbgToken } : {}),
    };
  }

  // Inherited routing from tagged iframe clientId (never proxy top-level document navigations)
  if (!isTopLevelDocNav && event.clientId && clientToPort.has(event.clientId)) {
    const port = clientToPort.get(event.clientId);
    const guestPath = stripVmParam(url);
    return {
      port,
      guestPath,
      tagClient: event.request.mode === "navigate",
      hostOnly: port === 9222 || isTidewavePath(guestPath),
    };
  }

  // Referer fallback (handles iframe subresources/sub-navs before resultingClientId registers; never top-level documents)
  const ref = !isTopLevelDocNav ? event.request.referrer || "" : "";
  if (ref) {
    try {
      const ru = new URL(ref);
      if (ru.origin === self.location.origin) {
        const rp = Number(ru.searchParams.get("__vm"));
        if (ALLOWED_PORTS.has(rp)) {
          const guestPath = stripVmParam(url);
          const refHostToken = ru.searchParams.get("__host") || null;
          const refDbgToken = rp === 4007 ? ru.searchParams.get("__dbg") || null : null;
          return {
            port: rp,
            guestPath,
            tagClient: event.request.mode === "navigate",
            hostOnly: isTidewavePath(guestPath),
            ...(refHostToken ? { hostToken: refHostToken } : {}),
            ...(refDbgToken ? { debuggerToken: refDbgToken } : {}),
          };
        }
      }
    } catch {}
  }

  return null;
}

const PREVIEW_MOBILE_INPUT_GUARD_STYLE =
  '<style id="phx-mobile-input-guard">@media (hover: none) and (pointer: coarse) { :is(input:not([type="checkbox" i], [type="radio" i], [type="range" i], [type="button" i], [type="submit" i], [type="reset" i], [type="file" i], [type="color" i], [type="hidden" i], [type="image" i]), textarea, select):not(.text-lg, .text-xl, .text-2xl, .text-3xl, .text-4xl, .text-5xl, .text-6xl) { font-size: max(16px, 1em); } }</style>';

const HTML_WS = "[ \\t\\n\\f\\r]";
const SAFE_OPEN_TAG_ATTRS = `(?:${HTML_WS}+[^\\x00-\\x20"'<>/=]+(?:=(?:"[^"<>]*"|'[^'<>]*'|[^\\x00-\\x20"'<>=\\x60/]+))?)*${HTML_WS}*`;
const WS_SHIM_PREAMBLE_RE = new RegExp(
  `^[\\uFEFF${HTML_WS.slice(1, -1)}]*(?:<!doctype(?:${HTML_WS}[^<>]*)?>${HTML_WS}*)?(?:<html${SAFE_OPEN_TAG_ATTRS}>${HTML_WS}*)?(<head${SAFE_OPEN_TAG_ATTRS}>)?`,
  "i",
);

function injectWsShim(html, port, debuggerToken = null) {
  const dbgAttr =
    port === 4007 && typeof debuggerToken === "string" && SAFE_TOKEN_RE.test(debuggerToken)
      ? ` data-debugger-token="${debuggerToken}"`
      : "";
  let tag = `<script src="/ws_shim.js" data-target-port="${port}"${dbgAttr}></script>`;
  if (port === 4007) {
    tag += `\n<script src="/ld_bridge.js"${dbgAttr}></script>`;
  }
  const needsMobileInputGuard = !html.includes('id="phx-mobile-input-guard"');
  const preambleMatch = WS_SHIM_PREAMBLE_RE.exec(html);
  const preamble = preambleMatch ? preambleMatch[0] : "";
  const matchedHead = Boolean(preambleMatch && preambleMatch[1]);
  const rest = html.slice(preamble.length);
  if (matchedHead) {
    if (needsMobileInputGuard) {
      if (/<\/head>/i.test(rest)) {
        const patchedRest = rest.replace(/<\/head>/i, (m) => `${PREVIEW_MOBILE_INPUT_GUARD_STYLE}\n${m}`);
        return `${preamble}\n${tag}${patchedRest}`;
      }
      return `${preamble}\n${tag}\n${PREVIEW_MOBILE_INPUT_GUARD_STYLE}${rest}`;
    }
    return `${preamble}\n${tag}${rest}`;
  }
  const injected = needsMobileInputGuard ? `${tag}\n${PREVIEW_MOBILE_INPUT_GUARD_STYLE}\n` : `${tag}\n`;
  return `${preamble}${injected}${rest}`;
}

async function proxyToGuest(event, target) {
  if (target.blockedTopLevel) {
    return new Response(
      `Service Unavailable (${target.reason || "top-level navigation to guest VM route is not allowed"})`,
      {
        status: 503,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      }
    );
  }
  if (target.forbidden) {
    return new Response(`Forbidden (${target.reason || "port not allowed"})`, {
      status: 403,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  let hostToken = target.hostToken || null;
  if (
    event.clientId &&
    !hostClientIds.has(event.clientId) &&
    ((!hostToken && !clientToHost.has(event.clientId)) ||
      (target.port === 4007 && !clientToPort.has(event.clientId)))
  ) {
    const probed = await probeClientForPort(event.clientId);
    if (!hostToken && probed && probed.role === "guest" && probed.hostToken) {
      hostToken = probed.hostToken;
    }
  }

  let host = null;
  if (target.directHostId) {
    try {
      const directClient = await self.clients.get(target.directHostId);
      if (directClient && (hostClientIds.has(directClient.id) || isEligibleHostClient(directClient))) {
        hostClientIds.add(directClient.id);
        host = directClient;
      }
    } catch {}
  } else {
    host = await getHostClient(event.clientId || null, hostToken);
  }
  if (!host) {
    return new Response("Phoenix VM is starting...", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (
    target.hostOnly &&
    (event.request.mode === "navigate" ||
      event.request.destination === "iframe" ||
      Boolean(event.resultingClientId) ||
      !event.clientId ||
      !hostClientIds.has(event.clientId) ||
      host.id !== event.clientId)
  ) {
    return new Response("Forbidden (host-only VM endpoint)", {
      status: 403,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  // Port 4007 (LiveDebugger) isolation: require private debuggerToken on navigation
  // and authenticated port 4007 or host clientId on subresources / /__vm/4007/*
  if (target.port === 4007) {
    const isPort4000Caller = Boolean(
      event.clientId && clientToPort.get(event.clientId) === 4000
    );
    const isHostCaller = Boolean(
      event.clientId && hostClientIds.has(event.clientId) && host && host.id === event.clientId
    );
    const isAuth4007Caller = Boolean(
      event.clientId && clientToPort.get(event.clientId) === 4007
    );
    const allowed4007 = isHostCaller || isAuth4007Caller;
    const hasValidDbgToken = isValidDebuggerTokenForHost(target.debuggerToken, host.id);

    let permitted = false;
    if (!isPort4000Caller) {
      if (target.port4007Scoped || !target.tagClient) {
        permitted = allowed4007;
      } else if (target.explicitVmParam) {
        permitted = hasValidDbgToken && (!event.clientId || allowed4007);
      } else {
        permitted = isAuth4007Caller || hasValidDbgToken;
      }
    }

    if (!permitted) {
      return new Response("Forbidden (port 4007 access denied)", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      });
    }
  }

  const effectiveHostId =
    (event.clientId &&
      (hostClientIds.has(event.clientId)
        ? event.clientId
        : clientToHost.get(event.clientId) || null)) ||
    host.id;

  if (target.tagClient && event.resultingClientId) {
    clientToPort.set(event.resultingClientId, target.port);
    if (effectiveHostId) {
      clientToHost.set(event.resultingClientId, effectiveHostId);
    }
    schedulePrune(event);
  } else if (
    event.resultingClientId &&
    effectiveHostId &&
    !hostClientIds.has(event.resultingClientId)
  ) {
    clientToHost.set(event.resultingClientId, effectiveHostId);
  }

  if (
    event.clientId &&
    clientToPort.has(event.clientId) &&
    !hostClientIds.has(event.clientId) &&
    !clientToHost.has(event.clientId)
  ) {
    clientToHost.set(event.clientId, host.id);
  }

  const req = event.request;
  const reqHeaders = [];
  for (const [k, v] of req.headers.entries()) {
    reqHeaders.push([k, v]);
  }
  let bodyBuf = null;
  if (req.method !== "GET" && req.method !== "HEAD") {
    const rawCl = req.headers.get("content-length");
    if (rawCl !== null) {
      const clNum = Number(rawCl.trim());
      if (Number.isFinite(clNum) && clNum > MAX_PROXY_REQUEST_BODY_BYTES) {
        return new Response("Payload Too Large", {
          status: 413,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cross-Origin-Resource-Policy": "same-origin",
          },
        });
      }
    }
    if (req.body && typeof req.body.getReader === "function") {
      const reader = req.body.getReader();
      const chunks = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          if (!value || !value.byteLength) continue;
          const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
          totalBytes += chunk.byteLength;
          if (totalBytes > MAX_PROXY_REQUEST_BODY_BYTES) {
            await reader.cancel().catch(() => {});
            return new Response("Payload Too Large", {
              status: 413,
              headers: {
                "Content-Type": "text/plain; charset=utf-8",
                "Cross-Origin-Resource-Policy": "same-origin",
              },
            });
          }
          chunks.push(chunk);
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      if (chunks.length === 0) {
        bodyBuf = new ArrayBuffer(0);
      } else if (
        chunks.length === 1 &&
        chunks[0].buffer instanceof ArrayBuffer &&
        chunks[0].byteOffset === 0 &&
        chunks[0].byteLength === chunks[0].buffer.byteLength
      ) {
        bodyBuf = chunks[0].buffer;
      } else {
        const merged = new Uint8Array(totalBytes);
        let offset = 0;
        for (const c of chunks) {
          merged.set(c, offset);
          offset += c.byteLength;
        }
        bodyBuf = merged.buffer;
      }
    } else {
      bodyBuf = await req.arrayBuffer();
      if (bodyBuf.byteLength > MAX_PROXY_REQUEST_BODY_BYTES) {
        return new Response("Payload Too Large", {
          status: 413,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cross-Origin-Resource-Policy": "same-origin",
          },
        });
      }
    }
  }

  const resp = await new Promise((resolve) => {
    const mc = new MessageChannel();
    const timer = setTimeout(() => {
      try { mc.port1.close(); } catch {}
      try { mc.port2.close(); } catch {}
      resolve({ error: "Timed out waiting for VM response" });
    }, 30000);
    mc.port1.onmessage = (ev) => {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      resolve(ev.data);
    };
    const msg = {
      type: "phx-http-request",
      port: target.port,
      method: req.method,
      path: target.guestPath,
      headers: reqHeaders,
      body: bodyBuf,
    };
    try {
      host.postMessage(msg, bodyBuf ? [mc.port2, bodyBuf] : [mc.port2]);
    } catch (err) {
      clearTimeout(timer);
      try { mc.port1.close(); } catch {}
      try { mc.port2.close(); } catch {}
      resolve({ error: `Failed to forward request to VM host (${err?.message || err})` });
    }
  });

  if (!resp || resp.error) {
    return new Response(`VM guest error on port ${target.port} (${resp?.error || "unknown"})`, {
      status: 502,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cross-Origin-Resource-Policy": "same-origin",
      },
    });
  }

  const outHeaders = new Headers();
  let contentType = "";

  for (const [name, val] of resp.headers || []) {
    const lk = String(name || "").trim().toLowerCase();
    if (
      !lk ||
      lk === "content-length" ||
      lk === "transfer-encoding" ||
      lk === "connection" ||
      lk === "set-cookie" ||
      lk === "x-frame-options" ||
      lk === "content-security-policy"
    ) {
      continue;
    }
    if (lk === "content-type") contentType = val;
    if (lk === "location") {
      let loc = val.replace(
        new RegExp(`^https?://(?:127\\.0\\.0\\.1|localhost):${target.port}(?=$|[/?#])`, "i"),
        ""
      );
      if (loc.startsWith("//")) {
        loc = "/" + loc.replace(/^\/+/, "");
      }
      try {
        const lu = new URL(loc, event.request.url);
        if (lu.protocol !== "http:" && lu.protocol !== "https:") {
          return new Response("Forbidden (invalid redirect location)", {
            status: 403,
            headers: {
              "Content-Type": "text/plain; charset=utf-8",
              "Cross-Origin-Resource-Policy": "same-origin",
            },
          });
        }
        if (lu.origin === self.location.origin) {
          const safePathname = "/" + lu.pathname.replace(/^\/+/, "");
          const expectedHostToken =
            target.hostToken || hostToken || getHostTokenForHost(effectiveHostId);
          const expectedDbgToken =
            target.port === 4007
              ? target.debuggerToken || getDebuggerTokenForHost(effectiveHostId)
              : null;
          const vmParams = lu.searchParams.getAll("__vm");
          const hostParams = lu.searchParams.getAll("__host");
          const dbgParams = lu.searchParams.getAll("__dbg");
          if (
            isTidewavePath(safePathname) ||
            isInternalVmProxyPath(safePathname) ||
            isStaticShellPath(safePathname, { failClosed: true }) ||
            isShareShellPath(safePathname, { failClosed: true }) ||
            vmParams.some((v) => v !== String(target.port)) ||
            (hostParams.length > 0 &&
              (!expectedHostToken || hostParams.some((v) => v !== expectedHostToken))) ||
            (dbgParams.length > 0 &&
              (target.port !== 4007 ||
                !expectedDbgToken ||
                dbgParams.some((v) => v !== expectedDbgToken)))
          ) {
            return new Response("Forbidden (cross-port or restricted VM redirect blocked)", {
              status: 403,
              headers: {
                "Content-Type": "text/plain; charset=utf-8",
                "Cross-Origin-Resource-Policy": "same-origin",
              },
            });
          }
          lu.searchParams.set("__vm", String(target.port));
          if (expectedHostToken) {
            lu.searchParams.set("__host", expectedHostToken);
          }
          if (expectedDbgToken) {
            lu.searchParams.set("__dbg", expectedDbgToken);
          }
          loc = lu.origin + safePathname + lu.search + lu.hash;
        } else {
          loc = lu.href;
        }
      } catch {
        return new Response("Forbidden (invalid redirect location)", {
          status: 403,
          headers: {
            "Content-Type": "text/plain; charset=utf-8",
            "Cross-Origin-Resource-Policy": "same-origin",
          },
        });
      }
      outHeaders.set("Location", loc);
      continue;
    }
    try {
      outHeaders.append(name, val);
    } catch {}
  }

  outHeaders.set("Cross-Origin-Resource-Policy", "same-origin");
  const status = Number(resp.status) || 200;
  const isHtml = contentType.toLowerCase().includes("text/html");
  const isRedirect =
    (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) &&
    outHeaders.has("location");
  const isNullBody =
    req.method === "HEAD" ||
    status === 204 ||
    status === 205 ||
    status === 304 ||
    (status >= 100 && status < 200) ||
    isRedirect;

  if (isHtml || event.request.mode === "navigate") {
    outHeaders.set("Cross-Origin-Embedder-Policy", "require-corp");
  }

  if (isNullBody) {
    return new Response(null, {
      status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  }

  if (isHtml && !outHeaders.has("content-encoding")) {
    const html = new TextDecoder().decode(resp.body);
    const dbgTokenForShim =
      target.port === 4007
        ? target.debuggerToken || getDebuggerTokenForHost(effectiveHostId)
        : null;
    const patched = injectWsShim(html, target.port, dbgTokenForShim);
    return new Response(patched, {
      status,
      statusText: resp.statusText,
      headers: outHeaders,
    });
  }

  return new Response(resp.body, {
    status,
    statusText: resp.statusText,
    headers: outHeaders,
  });
}

async function probeAndRouteFetch(event, url) {
  const isTopLevelDocNav =
    event.request.mode === "navigate" && event.request.destination === "document";
  const isNestedNav =
    event.request.mode === "navigate" && event.request.destination !== "document";
  if (isTopLevelDocNav) {
    return fetch(event.request);
  }
  const probed = await probeClientForPort(event.clientId);
  if (probed && probed.role === "guest" && ALLOWED_PORTS.has(probed.port)) {
    const guestPath = stripVmParam(url);
    return proxyToGuest(event, {
      port: probed.port,
      guestPath,
      tagClient: event.request.mode === "navigate",
      hostOnly: isTidewavePath(guestPath),
      hostToken: probed.hostToken || null,
      ...(probed.port === 4007 && probed.debuggerToken ? { debuggerToken: probed.debuggerToken } : {}),
    });
  }
  if (isNestedNav && isRootShellPath(url.pathname)) {
    return nestedRootShellForbiddenResponse();
  }
  return fetch(event.request);
}

async function routeNestedNavByReferrerClient(event, url) {
  const fallbackNonGuest = () =>
    isRootShellPath(url.pathname) ? nestedRootShellForbiddenResponse() : fetch(event.request);
  const ref = event.request.referrer || "";
  if (!ref) return fallbackNonGuest();
  let refUrl;
  try {
    refUrl = new URL(ref);
  } catch {
    return fallbackNonGuest();
  }
  if (refUrl.origin !== self.location.origin) {
    return fallbackNonGuest();
  }
  const isNestedNav =
    event.request.mode === "navigate" && event.request.destination !== "document";
  const isBareOriginReferrer = refUrl.pathname === "/" && !refUrl.search;
  const isPlugDebuggerActionPost =
    isNestedNav &&
    event.request.method === "POST" &&
    url.pathname === PLUG_DEBUGGER_ACTION_PATH &&
    !url.searchParams.has("__vm") &&
    !url.searchParams.has("__dbg");
  // Reject origin-only referrers except nested POST /__plug__/debugger/action under sole-host port 4000 isolation
  if (isBareOriginReferrer && !isPlugDebuggerActionPost) {
    return fallbackNonGuest();
  }

  let all;
  try {
    all = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
  } catch {
    return fallbackNonGuest();
  }

  // Fail closed when multiple top-level host windows exist (prevents cross-tab routing)
  const eligibleHosts = all.filter(
    (w) => w && w.id && (isEligibleHostClient(w) || hostClientIds.has(w.id))
  );
  if (eligibleHosts.length !== 1) {
    return fallbackNonGuest();
  }
  const soleHostId = eligibleHosts[0].id;

  const refNoHash = ref.split("#")[0];
  const matches = [];
  if (!isBareOriginReferrer) {
    for (const c of all) {
      if (!c || !c.id) continue;
      if (c.frameType !== "nested") continue;
      if (hostClientIds.has(c.id)) continue;
      if (typeof c.url !== "string" || !c.url) continue;
      if (c.url === ref || c.url.split("#")[0] === refNoHash) {
        // Strictly port 4000 only, never route port 4007 or synthesize debuggerToken from referrer,
        // and fail closed if any untagged or non-4000 nested client shares the referrer URL.
        const port = clientToPort.get(c.id);
        if (port !== 4000) {
          return fallbackNonGuest();
        }
        matches.push(c);
      }
    }
  } else if (isPlugDebuggerActionPost) {
    for (const c of all) {
      if (!c || !c.id) continue;
      if (c.frameType !== "nested") continue;
      if (hostClientIds.has(c.id)) continue;
      if (typeof c.url !== "string" || !c.url) continue;
      let cUrl;
      try {
        cUrl = new URL(c.url);
      } catch {
        continue;
      }
      if (cUrl.origin !== self.location.origin) continue;
      const port = clientToPort.get(c.id);
      if (port === 4007) continue;
      if (port !== 4000) {
        return fallbackNonGuest();
      }
      matches.push(c);
    }
  }

  // Fail closed unless there is EXACTLY ONE matching port-4000 nested guest client owned by the sole host
  if (matches.length !== 1) {
    return fallbackNonGuest();
  }

  const matched = matches[0];
  const hostId = clientToHost.get(matched.id) || null;
  if (!hostId || hostId !== soleHostId) {
    return fallbackNonGuest();
  }
  const guestPath = stripVmParam(url);
  if (isInternalVmProxyPath(guestPath)) {
    return proxyToGuest(event, {
      forbidden: true,
      reason: "navigation to internal VM proxy path is not allowed",
    });
  }
  const hostToken = getHostTokenForHost(hostId);

  return proxyToGuest(event, {
    port: 4000,
    guestPath,
    tagClient: true,
    hostOnly: isTidewavePath(guestPath),
    directHostId: hostId,
    ...(hostToken ? { hostToken } : {}),
  });
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  const isTopLevelDocNav =
    event.request.mode === "navigate" && event.request.destination === "document";
  const isNestedNav =
    event.request.mode === "navigate" && event.request.destination !== "document";
  if (
    isNestedNav &&
    (isStaticShellPath(url.pathname, { failClosed: true }) ||
      isShareShellPath(url.pathname, { failClosed: true }))
  ) {
    event.respondWith(
      new Response("Forbidden (IDE shell path cannot load in nested frame)", {
        status: 403,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cross-Origin-Resource-Policy": "same-origin",
        },
      })
    );
    return;
  }
  const hasVmOrDbgQuery = url.searchParams.has("__vm") || url.searchParams.has("__dbg");
  if (!isTopLevelDocNav || !hasVmOrDbgQuery) {
    if (isStaticShellPath(url.pathname)) return;
    if (
      event.request.destination === "document" &&
      isShareShellPath(url.pathname)
    ) {
      return;
    }
  }
  const target = resolveTarget(url, event);
  if (target) {
    event.respondWith(proxyToGuest(event, target));
    return;
  }
  if (isNestedNav && !event.clientId && event.request.referrer) {
    event.respondWith(routeNestedNavByReferrerClient(event, url));
    return;
  }
  if (event.clientId && !hostClientIds.has(event.clientId)) {
    if (event.request.cache === "only-if-cached" && event.request.mode !== "same-origin") {
      return;
    }
    event.respondWith(probeAndRouteFetch(event, url));
    return;
  }
  if (isNestedNav && isRootShellPath(url.pathname)) {
    event.respondWith(nestedRootShellForbiddenResponse());
  }
});
