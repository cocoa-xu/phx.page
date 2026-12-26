// Cluster Console Nodes list badge resolver and node card DOM builder.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { capitalizeWord, formatExpiryDate, roleDisplayLabel, createCodeSyncPill, resolveDisplayPgMajor } from "./ui_helpers.js";
import {
  createDom, isWebRole, plural, makeAct, createTrafficPill, createRetrySyncBtn,
} from "./console_onboarding.js";

export function resolveNodeBadges({
  node, active, mesh, dbHa = null, slotEnvConfig, providersList, routingPolicy, appliedEnvEpoch,
}) {
  const isSelf = node.nodeId === active.nodeId;
  const roleVal = node.role || "web";
  const effSlot = getEffectiveNodeVariant(node, routingPolicy);
  const peerMesh = !isSelf ? mesh?.peers?.[node.nodeId] || null : null;
  const provider = providersList.find((p) => p && p.nodeId === node.nodeId);
  const isPgHost = Boolean(
    (isSelf && mesh?.pg?.providing) || (!isSelf && peerMesh?.pgRole) || node.pgProviding || provider
  );
  const isPgRemote = Boolean(
    (isSelf && mesh?.pg?.remote && mesh.pg.remote.active !== false) ||
      (!isSelf && (peerMesh?.pgRemote || node.pgRemote))
  );
  const slotCfg = roleVal !== "db" ? slotEnvConfig?.slots?.[effSlot] || null : null;
  const slotStagedEpoch = Number.isFinite(slotCfg?.stagedEpoch) ? slotCfg.stagedEpoch : 0;
  const nodeAppliedEpoch = Number.isFinite(node.appliedEnvEpoch)
    ? node.appliedEnvEpoch
    : Number.isFinite(peerMesh?.appliedEnvEpoch)
      ? peerMesh.appliedEnvEpoch
      : isSelf && Number.isFinite(appliedEnvEpoch) ? appliedEnvEpoch : 0;
  const isNodeStale = Boolean(
    !node.offlineLocal &&
      roleVal !== "db" &&
      (node.stale || peerMesh?.stale || (slotStagedEpoch > 0 && nodeAppliedEpoch < slotStagedEpoch))
  );
  const hostPgMajor = resolveDisplayPgMajor(
    (isSelf ? mesh?.pg?.localPgMajor : (peerMesh?.pgMajor ?? provider?.pgMajor)) ?? provider?.pgMajor ?? dbHa?.pgMajor,
    null
  );
  const remotePgMajor = resolveDisplayPgMajor(
    (isSelf ? mesh?.pg?.remote?.pgMajor : peerMesh?.pgRemotePgMajor) ?? mesh?.pg?.remote?.pgMajor ?? dbHa?.pgMajor,
    null
  );
  return {
    isPgHost,
    isPgRemote,
    isNodeStale,
    hostDbName: (isSelf ? mesh?.pg?.localDbName : peerMesh?.pgDbName) || provider?.dbName || "",
    remoteDbName: (isSelf ? mesh?.pg?.remote?.dbName : peerMesh?.pgRemoteDbName) || "",
    hostPgMajor,
    remotePgMajor,
  };
}

export function createNodeCard({
  doc, node, active, mesh, nodeBadges, effectiveSlot, trafficSt,
  nodeCodeRelStatus, nodeCodeState, inFlightActions, manager, runExclusive, setNotice, onSyncPill,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  const isSelf = node.nodeId === active.nodeId;
  const role = node.role || "web";
  const mp = !isSelf ? mesh?.peers?.[node.nodeId] : null;

  const pill = (cls, text, title = "") => d.h("span", cls, title ? { text, title } : text);
  const meshBadge =
    isSelf && mesh?.beamReady
      ? pill("cc-mesh-pill is-linked", "BEAM", mesh.erlNode ? `Distributed Erlang node ${mesh.erlNode}` : "")
      : mp?.beamLinked
        ? pill("cc-mesh-pill is-linked", "BEAM", `Connected via Erlang Node.connect (${mp.erlNode || node.nodeId})`)
        : mp?.pqcState === "pqc_ready"
          ? pill("cc-mesh-pill", "Mesh")
          : mp?.pqcState === "connecting" || mp?.pqcState === "handshaking"
            ? pill("cc-mesh-pill", "Linking")
            : null;

  let codePill = null;
  if (nodeCodeRelStatus && nodeCodeRelStatus.status !== "Live" && nodeCodeRelStatus.status !== "Synced") {
    const displayRel =
      nodeCodeRelStatus.reason === "LIVE_UNKNOWN"
        ? { ...nodeCodeRelStatus, label: "Awaiting live pool" }
        : nodeCodeRelStatus;
    codePill = createCodeSyncPill(doc, displayRel, nodeCodeState);
    if (codePill) onSyncPill?.({ el: codePill, slot: effectiveSlot });
  }

  const hostPgShort = nodeBadges.hostPgMajor ? `PG ${nodeBadges.hostPgMajor} host` : "PG host";
  const hostPgFull = nodeBadges.hostPgMajor ? `PostgreSQL ${nodeBadges.hostPgMajor}` : "PostgreSQL";
  const remotePgShort = nodeBadges.remotePgMajor ? `PG ${nodeBadges.remotePgMajor}` : "PG";
  const remotePgFull = nodeBadges.remotePgMajor ? `PostgreSQL ${nodeBadges.remotePgMajor}` : "PostgreSQL";

  const titleRow = d.h(
    "div",
    "cc-node-head",
    d.h("span", "cc-node-label", node.label || node.nodeId),
    isSelf && pill("cc-self-tag", "This tab"),
    meshBadge,
    nodeBadges.isPgHost &&
      pill("cc-pg-pill is-host", hostPgShort, nodeBadges.hostDbName ? `Sharing ${hostPgFull} (${nodeBadges.hostDbName})` : ""),
    nodeBadges.isPgRemote &&
      pill("cc-pg-pill is-remote", remotePgShort, nodeBadges.remoteDbName ? `Connected to cluster ${remotePgFull} (${nodeBadges.remoteDbName})` : ""),
    nodeBadges.isNodeStale && pill("cc-stale-pill", "Env stale", "Staged slot environment updates pending apply"),
    codePill,
    node.offlineLocal && pill("cc-muted", "Offline")
  );

  const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
  const nodeExp = node.expiresAt || node.certExpiresAt;
  const metaRow = d.h(
    "div",
    "cc-node-meta",
    pill("cc-role-text", roleDisplayLabel(role)),
    isWebRole(role) && pill(`cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot)),
    pill("cc-muted", plural(vc, "viewer")),
    nodeExp && pill("cc-muted", `Expires ${formatExpiryDate(nodeExp)}`)
  );

  const right = d.h(
    "div",
    "cc-node-actions",
    trafficSt && !node.offlineLocal && createTrafficPill(d, trafficSt),
    isSelf &&
      nodeCodeRelStatus?.status === "Error" &&
      typeof manager.retryTagCodeSync === "function" &&
      createRetrySyncBtn(d, { cls: "btn sm", slot: effectiveSlot, inFlightActions, manager, act }),
    !isSelf &&
      active.isController &&
      d.btn(
        "btn sm ai-delete-btn",
        "Revoke",
        () => act(`revoke:${node.nodeId}`, () => manager.revokeNode(node.nodeId), `Revoked node ${node.label || node.nodeId}`, "Failed to revoke node"),
        { disabled: inFlightActions.has(`revoke:${node.nodeId}`) }
      )
  );

  return d.h(
    "div",
    `cc-node-card${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`,
    d.h("div", "cc-node-left", titleRow, metaRow),
    right
  );
}
