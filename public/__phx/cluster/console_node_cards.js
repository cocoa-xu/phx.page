// Cluster Console Nodes list badge resolver and node card DOM builder.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import {
  el,
  capitalizeWord,
  formatExpiryDate,
  roleDisplayLabel,
  createCodeSyncPill,
} from "./ui_helpers.js";

export function resolveNodeBadges({
  node,
  active,
  mesh,
  slotEnvConfig,
  providersList,
  routingPolicy,
  appliedEnvEpoch,
}) {
  const isSelfNode = node.nodeId === active.nodeId;
  const roleVal = node.role || "web";
  const effSlot = getEffectiveNodeVariant(node, routingPolicy);
  const peerMesh = !isSelfNode ? mesh?.peers?.[node.nodeId] || null : null;
  const isPgHost = Boolean(
    (isSelfNode && mesh?.pg?.providing) ||
      (!isSelfNode && peerMesh?.pgRole) ||
      Boolean(node.pgProviding) ||
      providersList.some((p) => p && p.nodeId === node.nodeId)
  );
  const isPgRemote = Boolean(
    (isSelfNode && mesh?.pg?.remote && mesh.pg.remote.active !== false) ||
      (!isSelfNode && (Boolean(peerMesh?.pgRemote) || Boolean(node.pgRemote)))
  );
  const slotCfg = roleVal !== "db" ? slotEnvConfig?.slots?.[effSlot] || null : null;
  const slotStagedEpoch = Number.isFinite(slotCfg?.stagedEpoch) ? slotCfg.stagedEpoch : 0;
  const nodeAppliedEpoch = Number.isFinite(node.appliedEnvEpoch)
    ? node.appliedEnvEpoch
    : Number.isFinite(peerMesh?.appliedEnvEpoch)
      ? peerMesh.appliedEnvEpoch
      : isSelfNode && Number.isFinite(appliedEnvEpoch)
        ? appliedEnvEpoch
        : 0;
  const isNodeStale = Boolean(
    !node.offlineLocal &&
      roleVal !== "db" &&
      (Boolean(node.stale) ||
        Boolean(peerMesh?.stale) ||
        (slotStagedEpoch > 0 && nodeAppliedEpoch < slotStagedEpoch))
  );
  const hostDbName =
    (isSelfNode ? mesh?.pg?.localDbName : peerMesh?.pgDbName) ||
    providersList.find((p) => p && p.nodeId === node.nodeId)?.dbName ||
    "";
  const remoteDbName =
    (isSelfNode ? mesh?.pg?.remote?.dbName : peerMesh?.pgRemoteDbName) || "";
  return { isPgHost, isPgRemote, isNodeStale, hostDbName, remoteDbName };
}

export function createNodeCard({
  doc,
  node,
  active,
  mesh,
  nodeBadges,
  effectiveSlot,
  trafficSt,
  nodeCodeRelStatus,
  nodeCodeState,
  inFlightActions,
  manager,
  runExclusive,
  setNotice,
  onSyncPill,
}) {
  const isSelf = node.nodeId === active.nodeId;
  const role = node.role || "web";
  const isWebCapable = role === "web" || role === "control";
  const card = el(
    doc,
    "div",
    `cc-node-card${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`
  );

  const left = el(doc, "div", "cc-node-left");
  const titleRow = el(doc, "div", "cc-node-head");
  titleRow.appendChild(el(doc, "span", "cc-node-label", node.label || node.nodeId));
  if (isSelf) {
    titleRow.appendChild(el(doc, "span", "cc-self-tag", "This tab"));
  }
  if (isSelf && mesh?.beamReady) {
    const beamBadge = el(doc, "span", "cc-mesh-pill is-linked", "BEAM");
    if (mesh.erlNode) beamBadge.title = `Distributed Erlang node ${mesh.erlNode}`;
    titleRow.appendChild(beamBadge);
  } else if (!isSelf && mesh?.peers?.[node.nodeId]) {
    const mp = mesh.peers[node.nodeId];
    if (mp.beamLinked) {
      const beamBadge = el(doc, "span", "cc-mesh-pill is-linked", "BEAM");
      beamBadge.title = `Connected via Erlang Node.connect (${mp.erlNode || node.nodeId})`;
      titleRow.appendChild(beamBadge);
    } else if (mp.pqcState === "pqc_ready") {
      titleRow.appendChild(el(doc, "span", "cc-mesh-pill", "Mesh"));
    } else if (mp.pqcState === "connecting" || mp.pqcState === "handshaking") {
      titleRow.appendChild(el(doc, "span", "cc-mesh-pill", "Linking"));
    }
  }
  if (nodeBadges.isPgHost) {
    const pgHostPill = el(doc, "span", "cc-pg-pill is-host", "PG 17 host");
    if (nodeBadges.hostDbName) {
      pgHostPill.title = `Sharing PostgreSQL 17 (${nodeBadges.hostDbName})`;
    }
    titleRow.appendChild(pgHostPill);
  }
  if (nodeBadges.isPgRemote) {
    const pgRemotePill = el(doc, "span", "cc-pg-pill is-remote", "PG 17");
    if (nodeBadges.remoteDbName) {
      pgRemotePill.title = `Connected to cluster PostgreSQL 17 (${nodeBadges.remoteDbName})`;
    }
    titleRow.appendChild(pgRemotePill);
  }
  if (nodeBadges.isNodeStale) {
    const stalePill = el(doc, "span", "cc-stale-pill", "Env stale");
    stalePill.title = "Staged slot environment updates pending apply";
    titleRow.appendChild(stalePill);
  }
  const showNodeCodePill =
    nodeCodeRelStatus &&
    nodeCodeRelStatus.status !== "Live" &&
    nodeCodeRelStatus.status !== "Synced";
  if (showNodeCodePill) {
    const codePill = createCodeSyncPill(doc, nodeCodeRelStatus, nodeCodeState);
    if (codePill) {
      titleRow.appendChild(codePill);
      onSyncPill?.({ el: codePill, slot: effectiveSlot });
    }
  }
  if (node.offlineLocal) {
    titleRow.appendChild(el(doc, "span", "cc-muted", "Offline"));
  }
  left.appendChild(titleRow);

  const metaRow = el(doc, "div", "cc-node-meta");
  metaRow.appendChild(el(doc, "span", "cc-role-text", roleDisplayLabel(role)));
  if (isWebCapable) {
    metaRow.appendChild(
      el(doc, "span", `cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot))
    );
  }
  const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
  metaRow.appendChild(el(doc, "span", "cc-muted", `${vc} ${vc === 1 ? "viewer" : "viewers"}`));
  const nodeExp = node.expiresAt || node.certExpiresAt;
  if (nodeExp) {
    metaRow.appendChild(el(doc, "span", "cc-muted", `Expires ${formatExpiryDate(nodeExp)}`));
  }
  left.appendChild(metaRow);
  card.appendChild(left);

  const right = el(doc, "div", "cc-node-actions");
  if (trafficSt && !node.offlineLocal) {
    const stPill = el(doc, "span", `cc-traffic-pill is-${trafficSt.state}`);
    const stDot = el(doc, "span", "cc-traffic-dot");
    stDot.setAttribute("aria-hidden", "true");
    stPill.appendChild(stDot);
    stPill.appendChild(el(doc, "span", "", trafficSt.label));
    right.appendChild(stPill);
  }
  if (
    isSelf &&
    nodeCodeRelStatus?.status === "Error" &&
    typeof manager.retryTagCodeSync === "function"
  ) {
    const btnRetry = el(doc, "button", "btn sm cc-sync-retry-btn", "Retry Sync");
    btnRetry.type = "button";
    btnRetry.disabled = inFlightActions.has(`code-sync-retry:${effectiveSlot}`);
    btnRetry.addEventListener("click", () => {
      setNotice("");
      void runExclusive(`code-sync-retry:${effectiveSlot}`, async () => {
        try {
          await manager.retryTagCodeSync();
          setNotice(`Retrying code sync for ${effectiveSlot}`);
        } catch (err) {
          setNotice(err?.message || "Failed to retry code sync", true);
        }
      });
    });
    right.appendChild(btnRetry);
  }
  if (!isSelf && active.isController) {
    const btnRevoke = el(doc, "button", "btn sm ai-delete-btn", "Revoke");
    btnRevoke.type = "button";
    btnRevoke.disabled = inFlightActions.has(`revoke:${node.nodeId}`);
    btnRevoke.addEventListener("click", () => {
      setNotice("");
      void runExclusive(`revoke:${node.nodeId}`, async () => {
        try {
          await manager.revokeNode(node.nodeId);
          setNotice(`Revoked node ${node.label || node.nodeId}`);
        } catch (err) {
          setNotice(err?.message || "Failed to revoke node", true);
        }
      });
    });
    right.appendChild(btnRevoke);
  }
  card.appendChild(right);
  return card;
}
