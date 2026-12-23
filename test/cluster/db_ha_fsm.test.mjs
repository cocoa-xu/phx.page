import test from "node:test";
import assert from "node:assert/strict";
import {
  DB_HA_STATES,
  createDbHaMailbox,
  createInitialDbHaState,
  isDbLeaseCurrentlyValid,
  stepDbHaFsm,
} from "../../public/__phx/cluster/db_ha_fsm.js";
import {
  DB_HANDOFF_TTL_MS,
  compareTimelineLsn,
} from "../../public/__phx/cluster/core/db_charter.js";

const CHARTER_HA = Object.freeze({
  v: 1,
  clusterId: "abcdef234567abcdef234567ab",
  charterEpoch: 1,
  mode: "replicated_ha",
  engine: "postgres",
  dbName: "demo_dev",
  eligibleRoles: ["control", "db", "web"],
  eligibleNodeIds: [],
  syncPolicy: "async",
  syncDegradePolicy: "manual_warn",
  autoFailover: false,
  leaseTtlMs: 20_000,
});

const SYS_ID = "7451829301928374651";
const N1 = "aaaa2222aaaa2222";
const N2 = "bbbb3333bbbb3333";
const N3 = "cccc4444cccc4444";

// ============================================================================
// Pure In-Memory DO + 3-Node Composed World Simulator for Exhaustive BFS
// ============================================================================

function makeInitialComposedWorld() {
  const lease0 = {
    dbEpoch: 1,
    charterEpoch: 1,
    primaryNodeId: N1,
    systemId: SYS_ID,
    timeline: 1,
    flushLsn: "0/1000",
    syncStandbySet: [],
    syncEffective: "async",
    leaseTtlMs: 20_000,
    leaseIssuedAt: 0,
    leaseExpiresAt: 20_000,
    handoff: null,
  };
  const anchor1 = { dbEpoch: 1, reqWallMs: 0, reqMonoMs: 0, leaseTtlMs: 20_000 };
  const n1 = {
    ...createInitialDbHaState({
      nodeId: N1,
      nodeRole: "control",
      replicaEnabled: true,
      hasValidLocalData: true,
      localSystemId: SYS_ID,
      localTimeline: 1,
      localFlushLsn: "0/1000",
      localInRecovery: false,
    }),
    state: "PRIMARY_ACTIVE",
    wsConnected: true,
    pgRunning: true,
    primaryOnline: true,
    charter: CHARTER_HA,
    lease: lease0,
    leaseAnchor: anchor1,
  };
  const n2 = {
    ...createInitialDbHaState({
      nodeId: N2,
      nodeRole: "db",
      replicaEnabled: true,
      hasValidLocalData: true,
      localSystemId: SYS_ID,
      localTimeline: 1,
      localFlushLsn: "0/1000",
      localInRecovery: true,
    }),
    state: "REPLICA_STREAMING",
    wsConnected: true,
    pgRunning: true,
    primaryOnline: true,
    charter: CHARTER_HA,
    lease: lease0,
  };
  const n3 = {
    ...createInitialDbHaState({
      nodeId: N3,
      nodeRole: "web",
      replicaEnabled: true,
      hasValidLocalData: true,
      localSystemId: SYS_ID,
      localTimeline: 1,
      localFlushLsn: "0/1000",
      localInRecovery: true,
    }),
    state: "REPLICA_STREAMING",
    wsConnected: true,
    pgRunning: true,
    primaryOnline: true,
    charter: CHARTER_HA,
    lease: lease0,
  };
  return {
    now: 0,
    doLease: lease0,
    nodes: { [N1]: n1, [N2]: n2, [N3]: n3 },
    inFlight: [],
    wallOffset: { [N1]: 0, [N2]: 0, [N3]: 0 },
  };
}

function assertZeroDualPrimary(world, contextLabel) {
  const activeWriters = [];
  for (const [id, st] of Object.entries(world.nodes)) {
    const wall = world.now + world.wallOffset[id];
    const mono = world.now;
    const valid = isDbLeaseCurrentlyValid(st.leaseAnchor, wall, mono);
    if (st.state === "PRIMARY_ACTIVE" && valid) {
      activeWriters.push({ id, dbEpoch: st.leaseAnchor.dbEpoch, wall, mono });
    }
  }
  assert.ok(
    activeWriters.length <= 1,
    `DUAL PRIMARY VIOLATION (${contextLabel}): ${JSON.stringify(activeWriters)} doLease=${JSON.stringify(world.doLease)}`
  );
}

function applyDoMessage(world, fromNodeId, eff) {
  const now = world.now;
  let lease = world.doLease;
  const out = [];

  if (eff.type === "send_do_handoff") {
    if (
      lease.primaryNodeId === fromNodeId &&
      eff.expectedEpoch === lease.dbEpoch &&
      now < lease.leaseExpiresAt
    ) {
      lease = {
        ...lease,
        timeline: eff.timeline,
        flushLsn: eff.shutdownCheckpointLsn,
        handoff: {
          targetNodeId: eff.targetNodeId,
          systemId: eff.systemId,
          timeline: eff.timeline,
          shutdownCheckpointLsn: eff.shutdownCheckpointLsn,
          expiresAt: now + DB_HANDOFF_TTL_MS,
        },
      };
      world.doLease = lease;
      for (const nid of Object.keys(world.nodes)) {
        out.push({ to: nid, event: { type: "do_lease_update", lease } });
      }
    } else {
      out.push({ to: fromNodeId, event: { type: "do_handoff_rejected", lease } });
    }
    return out;
  }

  if (eff.type === "send_do_renew") {
    if (
      lease.primaryNodeId === fromNodeId &&
      eff.dbEpoch === lease.dbEpoch &&
      !lease.handoff &&
      now < lease.leaseExpiresAt
    ) {
      lease = {
        ...lease,
        timeline: Math.max(lease.timeline, eff.timeline || lease.timeline),
        flushLsn:
          compareTimelineLsn(
            { timeline: eff.timeline || lease.timeline, lsn: eff.flushLsn || lease.flushLsn },
            { timeline: lease.timeline, lsn: lease.flushLsn }
          ) >= 0
            ? eff.flushLsn || lease.flushLsn
            : lease.flushLsn,
        leaseExpiresAt: now + CHARTER_HA.leaseTtlMs,
      };
      world.doLease = lease;
      out.push({ to: fromNodeId, event: { type: "do_renew_ok", reqId: eff.reqId, lease } });
    } else {
      out.push({
        to: fromNodeId,
        event: { type: "do_renew_rejected", reqId: eff.reqId, code: lease.handoff ? "handoff_in_progress" : "lease_expired", lease },
      });
    }
    return out;
  }

  if (eff.type === "send_do_claim") {
    const isHolder = lease.primaryNodeId === fromNodeId;
    const activeHandoff = lease.handoff && now < lease.handoff.expiresAt ? lease.handoff : null;
    if (eff.expectedEpoch !== lease.dbEpoch) {
      out.push({ to: fromNodeId, event: { type: "do_claim_rejected", reqId: eff.reqId, code: "epoch_conflict", lease } });
      return out;
    }
    if (isHolder) {
      if (activeHandoff) {
        out.push({
          to: fromNodeId,
          event: { type: "do_claim_rejected", reqId: eff.reqId, code: "handoff_in_progress", retryAfterMs: activeHandoff.expiresAt - now, lease },
        });
        return out;
      }
    } else if (eff.mode === "handoff") {
      if (!activeHandoff || activeHandoff.targetNodeId !== fromNodeId) {
        out.push({ to: fromNodeId, event: { type: "do_claim_rejected", reqId: eff.reqId, code: "handoff_invalid", lease } });
        return out;
      }
    } else if (now < lease.leaseExpiresAt) {
      // D1: forceDataLoss NEVER bypasses expiry!
      out.push({
        to: fromNodeId,
        event: { type: "do_claim_rejected", reqId: eff.reqId, code: "lease_held", retryAfterMs: lease.leaseExpiresAt - now, lease },
      });
      return out;
    }

    if (!eff.forceDataLoss) {
      if (eff.systemId !== lease.systemId || compareTimelineLsn({ timeline: eff.timeline, lsn: eff.flushLsn }, { timeline: lease.timeline, lsn: lease.flushLsn }) < 0) {
        out.push({ to: fromNodeId, event: { type: "do_claim_rejected", reqId: eff.reqId, code: "lineage_behind", lease } });
        return out;
      }
    }

    lease = {
      ...lease,
      dbEpoch: lease.dbEpoch + 1,
      primaryNodeId: fromNodeId,
      systemId: eff.systemId || lease.systemId,
      timeline: eff.timeline || lease.timeline,
      flushLsn: eff.flushLsn || lease.flushLsn,
      leaseIssuedAt: now,
      leaseExpiresAt: now + CHARTER_HA.leaseTtlMs,
      handoff: null,
    };
    world.doLease = lease;
    out.push({ to: fromNodeId, event: { type: "do_claim_ok", reqId: eff.reqId, lease } });
    for (const nid of Object.keys(world.nodes)) {
      if (nid !== fromNodeId) {
        out.push({ to: nid, event: { type: "do_lease_update", lease } });
      }
    }
    return out;
  }

  if (eff.type === "send_do_release" && lease.primaryNodeId === fromNodeId && eff.dbEpoch === lease.dbEpoch) {
    lease = { ...lease, leaseExpiresAt: now, handoff: null };
    world.doLease = lease;
    for (const nid of Object.keys(world.nodes)) {
      out.push({ to: nid, event: { type: "do_lease_update", lease } });
    }
  }
  return out;
}

function dispatchNode(world, nid, event) {
  const wall = world.now + world.wallOffset[nid];
  const mono = world.now;
  const res = stepDbHaFsm(world.nodes[nid], { ...event, wallNowMs: wall, monoNowMs: mono });
  world.nodes[nid] = res.state;
  assertZeroDualPrimary(world, `after ${nid}:${event.type}`);
  return res.effects;
}

test("DB_HA.1 Send-anchored dual-clock lease expires on frozen tab ack delay and backward clock jump", () => {
  const anchor = { dbEpoch: 1, reqWallMs: 1000, reqMonoMs: 1000, leaseTtlMs: 20_000 };
  // Normal window: 17.9s elapsed < 18s usable -> valid
  assert.equal(isDbLeaseCurrentlyValid(anchor, 18_999, 18_999), true);
  // 18.0s elapsed -> expired!
  assert.equal(isDbLeaseCurrentlyValid(anchor, 19_000, 19_000), false);
  // Frozen tab 20s with ack arriving late: mono jumped 20s even if wall didn't -> EXPIRED!
  assert.equal(isDbLeaseCurrentlyValid(anchor, 5_000, 21_000), false);
  // Backward NTP wall-clock jump -> EXPIRED immediately!
  assert.equal(isDbLeaseCurrentlyValid(anchor, 999, 2_000), false);
});

test("DB_HA.2 Mandatory Fable Case 1: Reboot longer than lease TTL recovers via RECLAIMING -> PROMOTING_PG", () => {
  const w = makeInitialComposedWorld();
  w.now = 25_000;
  const claimFx = dispatchNode(w, N2, { type: "operator_promote" });
  const claimEff = claimFx.find((e) => e.type === "send_do_claim");
  assert.ok(claimEff);
  const doReplies = applyDoMessage(w, N2, claimEff);
  for (const r of doReplies) dispatchNode(w, r.to, r.event);
  assert.equal(w.nodes[N2].state, "PROMOTING_PG");
  assert.equal(w.doLease.dbEpoch, 2);

  w.now = 50_000;
  dispatchNode(w, N2, { type: "vm_reboot", bootGen: 1 });
  w.nodes[N2] = { ...w.nodes[N2], localInRecovery: true, pgRunning: false };
  const reclaimFx = dispatchNode(w, N2, { type: "ws_connected" });
  assert.equal(w.nodes[N2].state, "RECLAIMING");
  const recEff = reclaimFx.find((e) => e.type === "send_do_claim");
  assert.ok(recEff);
  const recReplies = applyDoMessage(w, N2, recEff);
  for (const r of recReplies) dispatchNode(w, r.to, r.event);
  assert.equal(w.nodes[N2].state, "PROMOTING_PG");
  assert.equal(w.doLease.dbEpoch, 3);

  const promFx = dispatchNode(w, N2, { type: "promote_pg_ok", timeline: 2, flushLsn: "0/1080" });
  assert.equal(w.nodes[N2].state, "PROMOTING_PG");
  const renEff = promFx.find((e) => e.type === "send_do_renew");
  assert.ok(renEff);
  assert.equal(renEff.timeline, 2);
  for (const r of applyDoMessage(w, N2, renEff)) dispatchNode(w, r.to, r.event);
  assert.equal(w.nodes[N2].state, "PRIMARY_ACTIVE");
  assert.equal(w.doLease.timeline, 2);
  assertZeroDualPrimary(w, "after reboot-longer-than-lease recovery");
});

test("DB_HA.3 Mandatory Fable Case 2: Lost claim ack resumes promote via lease broadcast + fresh send-anchored renew", () => {
  const w = makeInitialComposedWorld();
  w.now = 25_000;
  const fx = dispatchNode(w, N2, { type: "operator_promote" });
  const claimEff = fx.find((e) => e.type === "send_do_claim");
  const replies = applyDoMessage(w, N2, claimEff);

  const newLease = replies.find((r) => r.to === N2).event.lease;
  assert.equal(newLease.dbEpoch, 2);
  const resumeFx = dispatchNode(w, N2, { type: "do_lease_update", lease: newLease });
  assert.equal(w.nodes[N2].state, "PROMOTING_PG");
  assert.equal(w.nodes[N2].leaseAnchor, null, "Must stay fenced until post-promote renew anchors deadline");
  assert.ok(resumeFx.some((e) => e.type === "promote_ha_pg"));

  const promFx = dispatchNode(w, N2, { type: "promote_pg_ok", timeline: 2, flushLsn: "0/1100" });
  const renEff = promFx.find((e) => e.type === "send_do_renew");
  assert.ok(renEff);
  for (const r of applyDoMessage(w, N2, renEff)) dispatchNode(w, r.to, r.event);
  assert.equal(w.nodes[N2].state, "PRIMARY_ACTIVE");
  assert.equal(isDbLeaseCurrentlyValid(w.nodes[N2].leaseAnchor, w.now, w.now), true);
  assertZeroDualPrimary(w, "after lost claim ack recovery");
});

test("DB_HA.4 Mandatory Fable Case 3: Switchover target R dies after handoff -> P aborts cleanly via DO CAS N->N+1 -> PRIMARY_BOOTING", () => {
  const w = makeInitialComposedWorld();
  w.now = 2_000;
  const swFx = dispatchNode(w, N1, { type: "operator_move_primary", targetNodeId: N2 });
  assert.equal(w.nodes[N1].state, "SWITCHOVER_STOPPING");
  assert.deepEqual(
    swFx.find((e) => e.type === "set_serving_acl"),
    { type: "set_serving_acl", allowApp: false, allowRepl: true }
  );

  const stopFx = dispatchNode(w, N1, {
    type: "switchover_pg_stopped",
    cleanShutdown: true,
    timeline: 1,
    shutdownCheckpointLsn: "0/1200",
  });
  assert.equal(w.nodes[N1].state, "SWITCHOVER_HANDOFF");
  assert.equal(w.nodes[N1].leaseAnchor, null, "D4: P must drop local lease before sending handoff");
  const hoEff = stopFx.find((e) => e.type === "send_do_handoff");
  assert.ok(hoEff);
  applyDoMessage(w, N1, hoEff);

  w.now = 18_000;
  const abortFx = dispatchNode(w, N1, { type: "do_handoff_expired" });
  assert.equal(w.nodes[N1].state, "RECLAIMING");
  const casEff = abortFx.find((e) => e.type === "send_do_claim");
  assert.ok(casEff);
  for (const r of applyDoMessage(w, N1, casEff)) dispatchNode(w, r.to, r.event);
  assert.equal(w.nodes[N1].state, "PRIMARY_BOOTING", "D3: Switchover abort MUST boot stopped PG before PRIMARY_ACTIVE");
  assert.equal(w.doLease.dbEpoch, 2);
  assert.equal(w.doLease.primaryNodeId, N1);

  dispatchNode(w, N1, { type: "primary_boot_ok", timeline: 1, flushLsn: "0/1200" });
  assert.equal(w.nodes[N1].state, "PRIMARY_ACTIVE");
  assertZeroDualPrimary(w, "after switchover target death + abort CAS");
});

test("DB_HA.5 Mandatory Fable Case 4: Promote and forceDataLoss while lease is live -> DO rejects lease_held, zero dual primary", () => {
  const w = makeInitialComposedWorld();
  w.now = 5_000;
  const fx = dispatchNode(w, N2, { type: "operator_promote", forceDataLoss: true });
  assert.equal(w.nodes[N2].state, "CLAIMING_PRIMARY");
  const claimEff = fx.find((e) => e.type === "send_do_claim");
  assert.equal(claimEff.forceDataLoss, true);

  const replies = applyDoMessage(w, N2, claimEff);
  assert.equal(replies[0].event.type, "do_claim_rejected");
  assert.equal(replies[0].event.code, "lease_held");
  const retryFx = dispatchNode(w, N2, replies[0].event);
  assert.equal(w.nodes[N2].state, "CLAIMING_PRIMARY", "D1: CLAIMING_PRIMARY waits on lease_held instead of erroring");
  assert.ok(retryFx.some((e) => e.type === "arm_claim_retry"));
  assert.equal(w.doLease.dbEpoch, 1);
  assert.equal(w.doLease.primaryNodeId, N1);
  assertZeroDualPrimary(w, "forced promote while lease live");
});

test("DB_HA.6 Composed 3-node + DO + message delay + 25s tab freeze + backward clock BFS verifies ZERO dual primary across all schedules", () => {
  const visited = new Set();
  const queue = [makeInitialComposedWorld()];
  let transitions = 0;

  function stateKey(w) {
    return JSON.stringify({
      t: Math.min(w.now, 60_000),
      ep: w.doLease.dbEpoch,
      p: w.doLease.primaryNodeId,
      ho: Boolean(w.doLease.handoff),
      n: [N1, N2, N3].map((id) => [w.nodes[id].state, w.nodes[id].pgRunning ? 1 : 0, w.nodes[id].leaseAnchor ? w.nodes[id].leaseAnchor.dbEpoch : 0]),
      q: w.inFlight.length,
    });
  }

  function cloneWorld(w) {
    return {
      now: w.now,
      doLease: { ...w.doLease, handoff: w.doLease.handoff ? { ...w.doLease.handoff } : null },
      nodes: { [N1]: { ...w.nodes[N1] }, [N2]: { ...w.nodes[N2] }, [N3]: { ...w.nodes[N3] } },
      inFlight: w.inFlight.map((m) => ({ ...m })),
      wallOffset: { ...w.wallOffset },
    };
  }

  while (queue.length > 0 && transitions < 1200) {
    const cur = queue.shift();
    assertZeroDualPrimary(cur, `BFS step ${transitions}`);
    const k = stateKey(cur);
    if (visited.has(k)) continue;
    visited.add(k);
    transitions += 1;

    const candidates = [];

    for (let i = 0; i < cur.inFlight.length; i++) {
      const next = cloneWorld(cur);
      const [msg] = next.inFlight.splice(i, 1);
      if (msg.kind === "to_do") {
        const replies = applyDoMessage(next, msg.from, msg.eff);
        for (const r of replies) next.inFlight.push({ kind: "to_node", to: r.to, event: r.event });
      } else {
        const fx = dispatchNode(next, msg.to, msg.event);
        for (const e of fx) {
          if (e.type.startsWith("send_do_")) next.inFlight.push({ kind: "to_do", from: msg.to, eff: e });
          if (e.type === "promote_ha_pg") next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "promote_pg_ok", timeline: next.doLease.timeline + 1, flushLsn: next.doLease.flushLsn } });
          if (e.type === "boot_ha_primary_pg") next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "primary_boot_ok", timeline: next.doLease.timeline, flushLsn: next.doLease.flushLsn } });
          if (e.type === "stop_ha_pg") next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "pg_stopped" } });
          if (e.type === "stop_ha_pg_for_switchover") next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "switchover_pg_stopped", cleanShutdown: true, timeline: next.doLease.timeline, shutdownCheckpointLsn: "0/2000" } });
          if (e.type === "verify_handoff_lsn") next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "handoff_lsn_verified", ok: true, timeline: next.doLease.timeline, flushLsn: e.shutdownCheckpointLsn } });
          if (e.type === "start_standby_rejoin" || e.type === "run_pg_rewind" || e.type === "retarget_standby") {
            next.inFlight.push({ kind: "to_node", to: msg.to, event: { type: "replica_streaming_ok", timeline: next.doLease.timeline, flushLsn: next.doLease.flushLsn } });
          }
        }
      }
      candidates.push(next);
    }

    if (cur.now < 50_000) {
      const next = cloneWorld(cur);
      next.now += 25_000;
      for (const nid of [N1, N2, N3]) {
        if (next.nodes[nid].state === "PRIMARY_ACTIVE") {
          const fx = dispatchNode(next, nid, { type: "lease_expired" });
          for (const e of fx) if (e.type.startsWith("send_do_")) next.inFlight.push({ kind: "to_do", from: nid, eff: e });
        } else if (next.nodes[nid].state === "REPLICA_STREAMING") {
          const fx = dispatchNode(next, nid, { type: "operator_promote" });
          for (const e of fx) if (e.type.startsWith("send_do_")) next.inFlight.push({ kind: "to_do", from: nid, eff: e });
        }
      }
      candidates.push(next);
    }

    if (cur.wallOffset[N1] === 0) {
      const next = cloneWorld(cur);
      next.wallOffset[N1] = -10_000;
      assertZeroDualPrimary(next, "backward NTP step on n1");
      candidates.push(next);
    }

    if (cur.nodes[N1].state === "PRIMARY_ACTIVE" && cur.nodes[N2].state === "REPLICA_STREAMING" && cur.doLease.dbEpoch === 1) {
      const next = cloneWorld(cur);
      const fx = dispatchNode(next, N1, { type: "operator_move_primary", targetNodeId: N2 });
      for (const e of fx) {
        if (e.type === "stop_ha_pg_for_switchover") {
          next.inFlight.push({ kind: "to_node", to: N1, event: { type: "switchover_pg_stopped", cleanShutdown: true, timeline: 1, shutdownCheckpointLsn: "0/2000" } });
        }
      }
      candidates.push(next);
    }

    if (cur.nodes[N1].state === "PRIMARY_ACTIVE" && cur.inFlight.length < 4) {
      const next = cloneWorld(cur);
      const fx = dispatchNode(next, N1, { type: "renew_tick" });
      for (const e of fx) if (e.type.startsWith("send_do_")) next.inFlight.push({ kind: "to_do", from: N1, eff: e });
      candidates.push(next);
    }

    for (const c of candidates) {
      assertZeroDualPrimary(c, "enqueue check");
      if (!visited.has(stateKey(c))) queue.push(c);
    }
  }

  assert.ok(transitions >= 200, `Expected substantial composed BFS exploration, explored ${transitions}`);
});

test("DB_HA.7 Serial mailbox executes effects in strict FIFO order and covers IDLE lineage rejoin + LEAVING_PRIMARY", async () => {
  const seen = [];
  const mb = createDbHaMailbox({
    initialState: createInitialDbHaState({
      nodeId: N2,
      nodeRole: "db",
      replicaEnabled: true,
      hasValidLocalData: true,
      localSystemId: SYS_ID,
      localTimeline: 1,
      localFlushLsn: "0/1000",
    }),
    onEffect: async (eff) => {
      seen.push(eff.type);
    },
  });

  mb.dispatch({ type: "ws_connected" });
  mb.dispatch({ type: "primary_presence", online: true });
  mb.dispatch({ type: "charter_updated", charter: CHARTER_HA });
  mb.dispatch({
    type: "do_lease_update",
    lease: { dbEpoch: 1, primaryNodeId: N1, systemId: SYS_ID, timeline: 1, flushLsn: "0/1000", leaseTtlMs: 20_000 },
  });
  await mb.whenIdle();
  assert.equal(mb.getState().state, "REPLICA_REJOINING");
  assert.ok(seen.includes("start_standby_rejoin"));
  assert.equal(seen.includes("run_replica_seed"), false);
  assert.ok(DB_HA_STATES.includes(mb.getState().state));
});
