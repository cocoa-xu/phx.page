// Dock tab SVG icon builders, cluster node slot resolution, and Env panel
// state projection and lazy mount controller.

const SVG_NS = "http://www.w3.org/2000/svg";
const VALID_CLUSTER_SLOTS = ["blue", "green", "canary"];

function createIconSvg(doc, childrenSpecs) {
  const svg = doc.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.45");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  for (const [tag, attrs] of childrenSpecs) {
    const node = doc.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    svg.appendChild(node);
  }
  return svg;
}

export function buildDatabaseTabIcon(doc = typeof document !== "undefined" ? document : null) {
  if (!doc) return null;
  return createIconSvg(doc, [
    ["ellipse", { cx: "8", cy: "4", rx: "5", ry: "2" }],
    ["path", { d: "M3 4v8c0 1.1 2.24 2 5 2s5-.9 5-2V4" }],
    ["path", { d: "M3 8c0 1.1 2.24 2 5 2s5-.9 5-2" }],
  ]);
}

export function buildEnvTabIcon(doc = typeof document !== "undefined" ? document : null) {
  if (!doc) return null;
  return createIconSvg(doc, [
    ["path", { d: "M2.5 4.5h3.5M9.5 4.5h4M2.5 8h7M13 8h.5M2.5 11.5h2M8 11.5h5.5" }],
    ["circle", { cx: "7.75", cy: "4.5", r: "1.5" }],
    ["circle", { cx: "11.25", cy: "8", r: "1.5" }],
    ["circle", { cx: "6.25", cy: "11.5", r: "1.5" }],
  ]);
}

export function resolveClusterNodeSlot(node, policy) {
  const slotsMap = policy?.payload?.nodeSlots || policy?.nodeSlots || null;
  const nid = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slotsMap && nid && Object.prototype.hasOwnProperty.call(slotsMap, nid)) {
    const ov = slotsMap[nid];
    if (VALID_CLUSTER_SLOTS.includes(ov)) return ov;
  }
  if (VALID_CLUSTER_SLOTS.includes(node?.variant)) return node.variant;
  return "blue";
}

export function buildEnvPanelState(ctx) {
  const dbInfo = ctx.actions.buildClusterDbInfo?.() || {};
  const clState = ctx.state.clusterManagerInstance?.getState?.() || null;
  const activeCluster = clState?.activeCluster || null;
  const isClusterConnected = Boolean(activeCluster && clState?.connectionState === "connected");
  const mesh = clState?.mesh || null;
  const myNodeId = activeCluster?.nodeId || "";
  const myRole = activeCluster?.role || "";
  const routingPolicy = clState?.routingPolicy || null;

  const effectiveSlot =
    isClusterConnected && myRole !== "db"
      ? mesh?.localSlot ||
        resolveClusterNodeSlot({ nodeId: myNodeId, variant: activeCluster?.variant }, routingPolicy)
      : "";

  const effectiveEnv = {};
  const remotePg = dbInfo.remoteClusterPg || (isClusterConnected ? mesh?.pg?.remote || null : null);
  const isRemotePg = Boolean(remotePg && remotePg.active !== false);
  const isLocalPg = !isRemotePg && (dbInfo.engine === "postgres" || dbInfo.postgresRunning);

  if (isRemotePg) {
    const dbName = remotePg.dbName || dbInfo.dbName || "demo_dev";
    const pgHost = remotePg.host || "127.0.0.1";
    const pgPort = String(remotePg.port || 15432);
    effectiveEnv.DATABASE_URL = `postgres://postgres:postgres@${pgHost}:${pgPort}/${dbName}`;
    effectiveEnv.PGHOST = pgHost;
    effectiveEnv.PGPORT = pgPort;
    effectiveEnv.PGDATABASE = dbName;
  } else if (isLocalPg) {
    const dbName = dbInfo.dbName || "demo_dev";
    effectiveEnv.DATABASE_URL = `postgres://postgres:postgres@127.0.0.1:5432/${dbName}`;
    effectiveEnv.PGHOST = "127.0.0.1";
    effectiveEnv.PGPORT = "5432";
    effectiveEnv.PGDATABASE = dbName;
  } else if (dbInfo.pathOrHost) {
    effectiveEnv.PHX_DB_PATH = dbInfo.pathOrHost;
  }

  if (effectiveSlot) {
    effectiveEnv.CLUSTER_SLOT = effectiveSlot;
  }

  const activeCustomEnv =
    isClusterConnected && mesh?.appliedEnv && typeof mesh.appliedEnv === "object"
      ? mesh.appliedEnv
      : ctx.state.workspaceDbInstance?.getClusterCustomEnv?.() || {};
  for (const [k, v] of Object.entries(activeCustomEnv)) {
    if (typeof k === "string" && typeof v === "string") {
      effectiveEnv[k] = v;
    }
  }

  const rawNodes = Array.isArray(clState?.nodes) ? clState.nodes : [];
  const nodesById = new Map();
  for (const n of rawNodes) {
    if (!n || !n.nodeId) continue;
    const isSelf = n.nodeId === myNodeId;
    const peerMesh = !isSelf ? mesh?.peers?.[n.nodeId] || null : null;
    nodesById.set(n.nodeId, {
      ...n,
      effectiveSlot: resolveClusterNodeSlot(n, routingPolicy),
      appliedEnvEpoch: isSelf
        ? Number.isFinite(mesh?.appliedEnvEpoch)
          ? mesh.appliedEnvEpoch
          : 0
        : Number.isFinite(peerMesh?.appliedEnvEpoch)
          ? peerMesh.appliedEnvEpoch
          : 0,
      stale: isSelf ? Boolean(mesh?.localStale) : Boolean(peerMesh?.stale),
    });
  }
  if (isClusterConnected && myNodeId && !nodesById.has(myNodeId)) {
    const selfStub = {
      nodeId: myNodeId,
      label: activeCluster?.label || myNodeId,
      role: myRole || "web",
      variant: activeCluster?.variant || "blue",
    };
    nodesById.set(myNodeId, {
      ...selfStub,
      effectiveSlot: resolveClusterNodeSlot(selfStub, routingPolicy),
      appliedEnvEpoch: Number.isFinite(mesh?.appliedEnvEpoch) ? mesh.appliedEnvEpoch : 0,
      stale: Boolean(mesh?.localStale),
    });
  }

  const rawProviders = Array.isArray(mesh?.pg?.providers) ? mesh.pg.providers : [];
  const pgProviders = rawProviders.map((p) => {
    const nodeMeta = nodesById.get(p.nodeId) || activeCluster?.knownNodes?.[p.nodeId] || null;
    const label = (p.isSelf ? activeCluster?.label : null) || nodeMeta?.label || p.nodeId;
    return { ...p, label };
  });

  const slotEnvConfig = mesh?.slotEnvConfig || clState?.slotEnvConfig || null;

  return {
    dbInfo,
    effectiveEnv,
    effectiveSlot,
    effectiveEnvEpoch: Number.isFinite(mesh?.appliedEnvEpoch) ? mesh.appliedEnvEpoch : 0,
    cluster: {
      active: isClusterConnected,
      connected: isClusterConnected,
      isController: Boolean(activeCluster?.isController),
      clusterId: activeCluster?.clusterId || "",
      nodeId: myNodeId,
      role: myRole,
      nodes: Array.from(nodesById.values()),
      pgProviders,
      slotEnvConfig,
    },
  };
}

export function createEnvPanelController(ctx) {
  const panelEnvEl = ctx.$("panel-env");
  let envPanelMountPromise = null;

  function getEnvPanelState() {
    return buildEnvPanelState(ctx);
  }

  async function ensureEnvPanelMounted() {
    if (!panelEnvEl) return null;
    if (!ctx.state.envPanelInstance) {
      if (!envPanelMountPromise) {
        envPanelMountPromise = ctx.modules
          .getEnvPanelModule()
          .then(({ createEnvPanel }) => {
            ctx.state.envPanelInstance = createEnvPanel({
              containerEl: panelEnvEl,
              getState: getEnvPanelState,
              onStageSlotEnv: async (slot, payload) => {
                const suite = await ctx.actions.getClusterSuite();
                return suite.manager.stageSlotEnv(slot, payload);
              },
              onApplySlotEnv: async (slot) => {
                const suite = await ctx.actions.getClusterSuite();
                return suite.manager.applySlotEnv(slot);
              },
              onSwitchToPostgres: async () => {
                await ctx.actions.handleSwitchDatabaseEngine?.("postgres");
              },
              onOpenClusterConsole: () => {
                void ctx.actions.openClusterConsoleModal?.();
              },
            });
            ctx.state.envPanelInstance.setVisible(ctx.state.dock?.isPanelVisible("env") ?? false);
            return ctx.state.envPanelInstance;
          })
          .catch((err) => {
            envPanelMountPromise = null;
            ctx.actions.logVm?.(`[env] Failed to load Env panel (${err.message})`);
            throw err;
          });
      }
      await envPanelMountPromise;
    }
    ctx.state.envPanelInstance?.updateState();
    return ctx.state.envPanelInstance;
  }

  function handleEnvPanelVisibility(visible) {
    if (visible) {
      void ensureEnvPanelMounted()
        .then((panel) => {
          if (!panel) return;
          panel.setVisible(true);
          panel.updateState();
        })
        .catch(() => {});
    } else if (ctx.state.envPanelInstance) {
      ctx.state.envPanelInstance.setVisible(false);
    }
  }

  return {
    buildEnvPanelState: getEnvPanelState,
    ensureEnvPanelMounted,
    handleEnvPanelVisibility,
  };
}
