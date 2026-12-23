import test from "node:test";
import assert from "node:assert/strict";

import {
  PG_PHASES,
  PG_EFFECT_TYPES,
  createInitialClusterPgState,
  canDeferClusterPg,
  stepClusterPgFsm,
} from "../../public/__phx/ide/workspace/cluster_pg_phase.js";
import { PG_EFFECT_HANDLER_TYPES } from "../../public/__phx/ide/vm/post_boot_hydrate.js";
import {
  CODE_SYNC_PHASES,
  CODE_SYNC_EFFECT_TYPES,
  MAX_POSTPONED,
  createInitialCodeSyncFsmState,
  canUseCrdt,
  canAcceptCommit,
  stepCodeSyncFsm,
  createCodeSyncMailbox,
} from "../../public/__phx/cluster/code_sync_fsm.js";
import { CODE_SYNC_EFFECT_HANDLER_KEYS } from "../../public/__phx/cluster/code_sync_engine.js";

const VALID_PHASES = new Set(PG_PHASES);
const READY_PHASES = new Set(["remote", "local", "none"]);
const MAX_BOOT_GEN = 2;

function stateKey(s) {
  return [
    s.phase,
    s.bootGen,
    s.enrollmentPending ? 1 : 0,
    s.enrollmentConnected ? 1 : 0,
    s.meshRosterSeen ? 1 : 0,
    s.localPgRunning ? 1 : 0,
    s.previewParked ? 1 : 0,
    s.slotEnvHeld ? 1 : 0,
    s.hardTimerArmed ? 1 : 0,
    s.graceTimerArmed ? 1 : 0,
  ].join("|");
}

function buildAlphabetForState(s) {
  const g = s.bootGen;
  const events = [
    { type: "enrollment_started", bootGen: g, wantsPg: false, isDbRole: false },
    { type: "enrollment_started", bootGen: g, wantsPg: true, isDbRole: false },
    { type: "enrollment_started", bootGen: g, wantsPg: true, isDbRole: true },
    { type: "enrollment_started", bootGen: g, wantsPg: false, isDbRole: true },
    { type: "enrollment_failed", bootGen: g, reason: "enrollment-failed" },
    { type: "enrollment_connected", bootGen: g },
    { type: "mesh_roster_seen", bootGen: g, hasProvider: false },
    { type: "mesh_roster_seen", bootGen: g, hasProvider: true },
    { type: "opfs_local_pg_started", bootGen: g },
    { type: "pg_attach_start", bootGen: g },
    { type: "pg_attach_ok", bootGen: g },
    { type: "pg_attach_failed", bootGen: g },
    { type: "grace_timeout", bootGen: g },
    { type: "hard_timeout", bootGen: g },
    { type: "fallback_local_pg_done", bootGen: g, ok: true },
    { type: "fallback_local_pg_done", bootGen: g, ok: false },
    { type: "fallback_local_pg_done", bootGen: g, ok: false, hasRemote: true },
    { type: "local_pg_stopped", bootGen: g },
    { type: "pg_detached", bootGen: g, localPgRunning: false },
    { type: "pg_detached", bootGen: g, localPgRunning: true },
  ];
  for (const usePgPreboot of [false, true]) {
    for (const canHotRebindPg of [false, true]) {
      for (const hasExistingDbEngine of [false, true]) {
        events.push({
          type: "opfs_seed_decide",
          bootGen: g,
          usePgPreboot,
          canHotRebindPg,
          hasExistingDbEngine,
        });
      }
    }
  }
  if (g < MAX_BOOT_GEN) {
    events.push({ type: "boot_reset", bootGen: g + 1 });
    events.push({ type: "boot_reset", bootGen: g + 1, preserveStartupEnrollment: true });
  }
  return events;
}

function buildStaleEventsForState(s) {
  const staleGen = s.bootGen - 1;
  return [
    { type: "boot_reset", bootGen: staleGen },
    { type: "boot_reset", bootGen: staleGen, preserveStartupEnrollment: true },
    { type: "enrollment_started", bootGen: staleGen, wantsPg: true, isDbRole: false },
    { type: "enrollment_failed", bootGen: staleGen, reason: "stale" },
    { type: "enrollment_connected", bootGen: staleGen },
    { type: "mesh_roster_seen", bootGen: staleGen, hasProvider: false },
    { type: "mesh_roster_seen", bootGen: staleGen, hasProvider: true },
    { type: "opfs_seed_decide", bootGen: staleGen, usePgPreboot: true, canHotRebindPg: true, hasExistingDbEngine: false },
    { type: "opfs_local_pg_started", bootGen: staleGen },
    { type: "pg_attach_start", bootGen: staleGen },
    { type: "pg_attach_ok", bootGen: staleGen },
    { type: "pg_attach_failed", bootGen: staleGen },
    { type: "grace_timeout", bootGen: staleGen },
    { type: "hard_timeout", bootGen: staleGen },
    { type: "fallback_local_pg_done", bootGen: staleGen, ok: true },
    { type: "local_pg_stopped", bootGen: staleGen },
    { type: "pg_detached", bootGen: staleGen, localPgRunning: false },
  ];
}

test("Exhaustive BFS formal model check of stepClusterPgFsm proves all safety and liveness invariants on 100% of reachable states", () => {
  const initial = createInitialClusterPgState(0);
  const visited = new Map();
  const revAdjSameGen = new Map();
  const queue = [];

  const initKey = stateKey(initial);
  visited.set(initKey, initial);
  revAdjSameGen.set(initKey, new Set());
  queue.push(initial);

  let totalEdges = 0;
  let staleChecks = 0;
  let idempotencyChecks = 0;
  let maxGraceArmedTransitions = 0;
  const seenPgEffects = new Set();
  const phaseCounts = Object.fromEntries(PG_PHASES.map((p) => [p, 0]));

  for (let qi = 0; qi < queue.length; qi += 1) {
    const s = queue[qi];
    const sk = stateKey(s);

    // Invariant 1 NO_INVALID_PHASE
    assert.ok(VALID_PHASES.has(s.phase), `NO_INVALID_PHASE violated (${s.phase})`);
    phaseCounts[s.phase] += 1;

    // Invariant 2 NO_PREVIEW_REVEAL_WHILE_DEFERRED and strict zero PG ghost-state phase invariants
    if (s.phase === "deferred_waiting") {
      assert.equal(s.previewParked, true, `NO_PREVIEW_REVEAL_WHILE_DEFERRED previewParked must be true in deferred_waiting (${sk})`);
      assert.equal(s.slotEnvHeld, true, `NO_PREVIEW_REVEAL_WHILE_DEFERRED slotEnvHeld must be true in deferred_waiting (${sk})`);
      assert.equal(s.localPgRunning, false, `localPgRunning must be false in deferred_waiting (${sk})`);
      assert.equal(s.hardTimerArmed, true, `hardTimerArmed must be true in deferred_waiting (${sk})`);
    } else if (s.phase === "local_starting") {
      assert.equal(s.previewParked, true, `previewParked must be true in local_starting (${sk})`);
      assert.equal(s.slotEnvHeld, true, `slotEnvHeld must be true in local_starting (${sk})`);
      assert.equal(s.localPgRunning, false, `localPgRunning must be false in local_starting (${sk})`);
    } else if (s.phase === "attaching") {
      assert.equal(s.previewParked, s.slotEnvHeld, `attaching previewParked must equal slotEnvHeld (${sk})`);
      assert.equal(s.previewParked && s.localPgRunning, false, `attaching cannot be both parked and localPgRunning (${sk})`);
    } else {
      assert.equal(s.previewParked, false, `previewParked must be false in ${s.phase} (${sk})`);
      assert.equal(s.slotEnvHeld, false, `slotEnvHeld must be false in ${s.phase} (${sk})`);
      if (s.phase === "none") {
        assert.equal(s.enrollmentPending, false, `none must have enrollmentPending=false (${sk})`);
        assert.equal(s.localPgRunning, false, `none must have localPgRunning=false (${sk})`);
      } else if (s.phase === "enrollment_pending") {
        assert.equal(s.enrollmentPending, true, `enrollment_pending must have enrollmentPending=true (${sk})`);
        assert.equal(s.localPgRunning, false, `enrollment_pending must have localPgRunning=false (${sk})`);
      } else if (s.phase === "local") {
        assert.equal(s.enrollmentPending, false, `local must have enrollmentPending=false (${sk})`);
        assert.equal(s.localPgRunning, true, `local must have localPgRunning=true (${sk})`);
      } else if (s.phase === "remote") {
        assert.equal(s.enrollmentPending, false, `remote must have enrollmentPending=false (${sk})`);
        assert.equal(s.localPgRunning, false, `remote must have localPgRunning=false (${sk})`);
      }
    }

    // Invariant 5 NO_ORPHAN_TIMERS
    if (s.phase !== "deferred_waiting") {
      assert.equal(s.hardTimerArmed, false, `NO_ORPHAN_TIMERS hardTimerArmed must be false in ${s.phase} (${sk})`);
      assert.equal(s.graceTimerArmed, false, `NO_ORPHAN_TIMERS graceTimerArmed must be false in ${s.phase} (${sk})`);
    }

    // Invariant 6 STALE_BOOTGEN_FENCED
    for (const staleEv of buildStaleEventsForState(s)) {
      const staleRes = stepClusterPgFsm(s, staleEv);
      assert.deepEqual(staleRes.state, s, `STALE_BOOTGEN_FENCED state changed on ${staleEv.type} from ${sk}`);
      assert.equal(staleRes.effects.length, 0, `STALE_BOOTGEN_FENCED emitted effects on ${staleEv.type} from ${sk}`);
      staleChecks += 1;
    }

    // Invariant 8 SINGLE_REVEAL_IDEMPOTENCY
    const firstOk = stepClusterPgFsm(s, { type: "pg_attach_ok", bootGen: s.bootGen });
    const firstReveals = firstOk.effects.filter((e) => e.type === "reveal_preview").length;
    assert.ok(firstReveals <= 1, `SINGLE_REVEAL_IDEMPOTENCY emitted ${firstReveals} reveals from ${sk}`);
    const dupOk = stepClusterPgFsm(firstOk.state, { type: "pg_attach_ok", bootGen: firstOk.state.bootGen });
    assert.deepEqual(dupOk.state, firstOk.state, `SINGLE_REVEAL_IDEMPOTENCY duplicate pg_attach_ok mutated state from ${sk}`);
    assert.equal(dupOk.effects.length, 0, `SINGLE_REVEAL_IDEMPOTENCY duplicate pg_attach_ok emitted effects from ${sk}`);
    idempotencyChecks += 1;

    // Expand all outgoing transitions
    for (const ev of buildAlphabetForState(s)) {
      const res = stepClusterPgFsm(s, ev);
      const ns = res.state;
      const fx = res.effects;
      totalEdges += 1;
      for (const eff of fx) seenPgEffects.add(eff.type);

      // Invariant 3 LOCAL_STARTING_ACCEPTS_PG_ATTACH_OK (RT1 P1-4 / RT2 P1-1)
      if (s.phase === "local_starting" && ev.type === "pg_attach_ok") {
        assert.equal(ns.phase, "remote", `pg_attach_ok in local_starting must transition to remote (${sk})`);
        assert.ok(fx.some((e) => e.type === "reveal_preview"), `pg_attach_ok in local_starting must reveal preview (${sk})`);
        assert.ok(fx.some((e) => e.type === "drain_slot_env"), `pg_attach_ok in local_starting must drain slot env (${sk})`);
      }

      // Invariant 4 NO_FALLBACK_AFTER_REMOTE (never from remote, local, or attaching)
      if (s.phase === "remote" || s.phase === "local" || s.phase === "attaching") {
        assert.equal(
          fx.some((e) => e.type === "start_local_pg_fallback"),
          false,
          `NO_FALLBACK_AFTER_REMOTE emitted start_local_pg_fallback from ${s.phase} (${sk} via ${ev.type})`
        );
      }

      // Strict deferral gate check
      if (ev.type === "opfs_seed_decide" && s.phase !== "deferred_waiting") {
        const allowed = canDeferClusterPg({
          enrollmentPending: s.enrollmentPending,
          usePgPreboot: ev.usePgPreboot,
          canHotRebindPg: ev.canHotRebindPg,
          hasExistingDbEngine: ev.hasExistingDbEngine,
        });
        if (!allowed) {
          assert.notEqual(
            ns.phase,
            "deferred_waiting",
            `opfs_seed_decide entered deferred_waiting without satisfying strict gate (${sk})`
          );
        }
      }

      // B2 check enrollment_connected NEVER arms grace timer
      if (ev.type === "enrollment_connected") {
        assert.equal(ns.graceTimerArmed, s.graceTimerArmed, `B2 enrollment_connected must not alter graceTimerArmed (${sk})`);
        assert.equal(fx.some((e) => e.type === "arm_grace_timer"), false, `B2 enrollment_connected must not arm grace timer (${sk})`);
      }

      if (ev.type === "mesh_roster_seen" && !ev.hasProvider && !s.graceTimerArmed && ns.graceTimerArmed) {
        maxGraceArmedTransitions += 1;
      }

      // Timer exit discipline every dropped timer emits clear_*_timer
      if (s.hardTimerArmed && !ns.hardTimerArmed) {
        assert.ok(fx.some((e) => e.type === "clear_hard_timer"), `Timer exit discipline missing clear_hard_timer (${sk} via ${ev.type})`);
      }
      if (s.graceTimerArmed && !ns.graceTimerArmed) {
        assert.ok(fx.some((e) => e.type === "clear_grace_timer"), `Timer exit discipline missing clear_grace_timer (${sk} via ${ev.type})`);
      }

      const nk = stateKey(ns);
      if (!visited.has(nk)) {
        visited.set(nk, ns);
        revAdjSameGen.set(nk, new Set());
        queue.push(ns);
      }
      if (ev.type !== "boot_reset") {
        revAdjSameGen.get(nk).add(sk);
      }
    }
  }

  // Verify every phase in PG_PHASES is genuinely reachable (no dead code phases)
  for (const phase of PG_PHASES) {
    assert.ok(phaseCounts[phase] > 0, `Expected phase ${phase} to be reachable in BFS exploration`);
  }
  assert.ok(maxGraceArmedTransitions > 0, "Expected B2 mesh_roster_seen(hasProvider=false) grace arming transitions to be reachable");

  // Invariant 7 LIVENESS_EVENTUAL_READY (same-bootGen reverse BFS, zero boot_reset cheating)
  const distToReady = new Map();
  const revQueue = [];
  for (const [k, s] of visited.entries()) {
    if (READY_PHASES.has(s.phase)) {
      distToReady.set(k, 0);
      revQueue.push(k);
    }
  }
  let maxDistToReady = 0;
  for (let i = 0; i < revQueue.length; i += 1) {
    const cur = revQueue[i];
    const nextDist = distToReady.get(cur) + 1;
    for (const prev of revAdjSameGen.get(cur) || []) {
      if (!distToReady.has(prev)) {
        distToReady.set(prev, nextDist);
        if (nextDist > maxDistToReady) maxDistToReady = nextDist;
        revQueue.push(prev);
      }
    }
  }

  const deadlocks = [];
  for (const k of visited.keys()) {
    if (!distToReady.has(k)) deadlocks.push(k);
  }
  assert.deepEqual(deadlocks, [], `LIVENESS_EVENTUAL_READY found trap/deadlock states (${deadlocks.join(", ")})`);
  assert.equal(distToReady.size, visited.size);
  // Strict 1-to-1 effect-handler parity between FSM emissions and post_boot_hydrate handlers
  assert.deepEqual([...seenPgEffects].sort(), [...PG_EFFECT_TYPES].sort(), "Every emitted PG effect must match PG_EFFECT_TYPES 1-to-1");
  assert.deepEqual([...PG_EFFECT_TYPES].sort(), [...PG_EFFECT_HANDLER_TYPES].sort(), "PG_EFFECT_TYPES must match real PG_EFFECT_HANDLER_TYPES 1-to-1");

  console.log(
    `[gen_statem_model_check] cluster_pg_phase proved ${visited.size} reachable states, ${totalEdges} transitions, ${staleChecks} stale-gen checks, ${idempotencyChecks} idempotency checks, maxDistToReady=${maxDistToReady}, phases=${JSON.stringify(phaseCounts)}`
  );
});

// ============================================================================
// Exhaustive BFS Formal Model Checker for stepCodeSyncFsm and createCodeSyncMailbox
// ============================================================================

const VALID_CODE_SYNC_PHASES = new Set(CODE_SYNC_PHASES);
const ASYNC_OP_EFFECTS = new Set([
  "begin_join_settle",
  "start_fetch",
  "start_apply",
  "start_commit",
  "start_tag_switch",
  "update_tag_switch_target",
]);
const CANON_OP_GEN = 10;
const CANON_TAG_EPOCH = 5;

function codeSyncStateKey(s) {
  return [
    s.phase,
    s.hasVm ? 1 : 0,
    s.joinSettled ? 1 : 0,
    s.waitingLiveUnknown ? 1 : 0,
    s.dirtyDiskPending ? 1 : 0,
    s.pendingTagSwitch ? 1 : 0,
    s.lastError ? 1 : 0,
  ].join("|");
}

function canonicalizeCodeSyncState(s) {
  return {
    phase: s.phase,
    opGen: CANON_OP_GEN,
    tagEpoch: CANON_TAG_EPOCH,
    hasVm: Boolean(s.hasVm),
    joinSettled: Boolean(s.joinSettled),
    waitingLiveUnknown: Boolean(s.waitingLiveUnknown),
    dirtyDiskPending: Boolean(s.dirtyDiskPending),
    pendingTagSwitch: s.pendingTagSwitch ? "green" : null,
    lastError: s.lastError ? { code: "err", detail: "err" } : null,
  };
}

function buildCodeSyncAlphabet(g) {
  return [
    { type: "start", hasVm: false },
    { type: "start", hasVm: true },
    { type: "stop" },
    { type: "vm_ready" },
    { type: "vm_not_ready" },
    { type: "vm_not_ready", opGen: g },
    { type: "tag_changed", targetTag: "green", flushFirst: false },
    { type: "tag_changed", targetTag: "green", flushFirst: true },
    { type: "tag_switch_done", opGen: g },
    { type: "join_settled", opGen: g, outcome: "converged" },
    { type: "join_settled", opGen: g, outcome: "need_sync", peerId: "peer-1" },
    { type: "join_settled", opGen: g, outcome: "waiting_live" },
    { type: "live_unknown" },
    { type: "need_sync", peerId: "peer-1" },
    { type: "fetch_done", opGen: g, skipped: false },
    { type: "fetch_done", opGen: g, skipped: true },
    { type: "fetch_failed", opGen: g, noCandidates: false, error: { code: "net", detail: "net" } },
    { type: "fetch_failed", opGen: g, noCandidates: true },
    { type: "apply_done", opGen: g },
    { type: "apply_done", opGen: g, postApplyError: { code: "compile", detail: "compile" } },
    { type: "apply_requeue", opGen: g },
    { type: "apply_failed", opGen: g, vmNotReady: false, aborted: false, error: { code: "disk", detail: "disk" } },
    { type: "apply_failed", opGen: g, vmNotReady: true },
    { type: "apply_failed", opGen: g, aborted: true },
    { type: "local_dirty", rescan: true },
    { type: "editor_save", payload: { path: "lib/a.ex" } },
    { type: "commit_done", opGen: g, needSync: false },
    { type: "commit_done", opGen: g, needSync: true },
    { type: "commit_failed", opGen: g, vmNotReady: false, error: { code: "commit", detail: "commit" } },
    { type: "commit_failed", opGen: g, vmNotReady: true },
    { type: "rebase_verified", needSync: false, awaitingManifest: false },
    { type: "rebase_verified", needSync: true, awaitingManifest: false, peerId: "peer-1" },
    { type: "rebase_verified", awaitingManifest: true },
    { type: "retry", needSync: false, waitingLive: false },
    { type: "retry", needSync: true, waitingLive: false },
    { type: "retry", needSync: false, waitingLive: true },
  ];
}

function buildWrongOpGenEvents(g) {
  const wrongGens = [g - 1, g + 1];
  const out = [];
  for (const wg of wrongGens) {
    out.push(
      { type: "vm_not_ready", opGen: wg },
      { type: "tag_switch_done", opGen: wg },
      { type: "join_settled", opGen: wg, outcome: "converged" },
      { type: "join_settled", opGen: wg, outcome: "need_sync" },
      { type: "fetch_done", opGen: wg, skipped: false },
      { type: "fetch_failed", opGen: wg, noCandidates: false, error: { code: "stale" } },
      { type: "apply_done", opGen: wg },
      { type: "apply_requeue", opGen: wg },
      { type: "apply_failed", opGen: wg, vmNotReady: false, aborted: false, error: { code: "stale" } },
      { type: "commit_done", opGen: wg, needSync: false },
      { type: "commit_failed", opGen: wg, vmNotReady: false, error: { code: "stale" } },
    );
  }
  return out;
}

test("Exhaustive BFS formal model check of stepCodeSyncFsm proves all safety and liveness invariants on 100% of reachable states", () => {
  const initial = canonicalizeCodeSyncState(createInitialCodeSyncFsmState());
  const visited = new Map();
  const revAdjActive = new Map();
  const queue = [];

  const initKey = codeSyncStateKey(initial);
  visited.set(initKey, initial);
  revAdjActive.set(initKey, new Set());
  queue.push(initial);

  let totalEdges = 0;
  let staleGenChecks = 0;
  const seenCodeSyncEffects = new Set();
  const phaseCounts = Object.fromEntries(CODE_SYNC_PHASES.map((p) => [p, 0]));

  for (let qi = 0; qi < queue.length; qi += 1) {
    const s = queue[qi];
    const sk = codeSyncStateKey(s);

    // Invariant 1 NO_INVALID_PHASE and tight pendingTagSwitch invariant
    assert.ok(VALID_CODE_SYNC_PHASES.has(s.phase), `NO_INVALID_PHASE violated (${s.phase})`);
    assert.equal(Boolean(s.pendingTagSwitch), s.phase === "tag_switching", `PENDING_TAG_SWITCH_TIGHT violated on ${sk}`);
    phaseCounts[s.phase] += 1;

    // Invariant 2 CRDT_STRICTLY_GATED_ON_CONVERGENCE and phase structural invariants
    const expectedCrdt = Boolean(
      (s.phase === "converged" || s.phase === "committing") &&
      s.hasVm && s.joinSettled && !s.waitingLiveUnknown
    );
    assert.equal(canUseCrdt(s), expectedCrdt, `canUseCrdt mismatch on ${sk}`);
    if (s.phase === "converged") {
      assert.equal(s.hasVm, true, `converged requires hasVm=true (${sk})`);
      assert.equal(s.joinSettled, true, `converged requires joinSettled=true (${sk})`);
      assert.equal(s.waitingLiveUnknown, false, `converged requires waitingLiveUnknown=false (${sk})`);
      assert.equal(s.dirtyDiskPending, false, `converged requires dirtyDiskPending=false (${sk})`);
      assert.equal(canUseCrdt(s), true, `converged must always permit CRDT (${sk})`);
    } else if (s.phase === "committing") {
      assert.equal(s.hasVm, true, `committing requires hasVm=true (${sk})`);
      assert.equal(s.joinSettled, true, `committing requires joinSettled=true (${sk})`);
      assert.equal(s.waitingLiveUnknown, false, `committing requires waitingLiveUnknown=false (${sk})`);
    } else {
      assert.equal(canUseCrdt(s), false, `CRDT must NEVER be enabled in phase ${s.phase} (${sk})`);
      if (s.phase === "pulling" || s.phase === "applying") {
        assert.equal(s.hasVm, true, `${s.phase} requires hasVm=true (${sk})`);
        assert.equal(s.joinSettled, true, `${s.phase} requires joinSettled=true (${sk})`);
      }
      if (s.phase === "no_vm") {
        assert.equal(s.hasVm, false, `no_vm requires hasVm=false (${sk})`);
      }
    }

    // Invariant 4 STALE_AND_FUTURE_OPGEN_FENCED
    for (const wrongEv of buildWrongOpGenEvents(s.opGen)) {
      const res = stepCodeSyncFsm(s, wrongEv);
      assert.deepEqual(res.state, s, `STALE_OPGEN_FENCED mutated state on ${wrongEv.type}(opGen=${wrongEv.opGen}) from ${sk}`);
      assert.equal(res.effects.length, 0, `STALE_OPGEN_FENCED emitted effects on ${wrongEv.type} from ${sk}`);
      assert.equal(res.postpone, false, `STALE_OPGEN_FENCED postponed ${wrongEv.type} from ${sk}`);
      staleGenChecks += 1;
    }

    // Expand every outgoing transition in the event alphabet
    for (const ev of buildCodeSyncAlphabet(s.opGen)) {
      const res = stepCodeSyncFsm(s, ev);
      const ns = res.state;
      const fx = res.effects;
      totalEdges += 1;
      for (const eff of fx) seenCodeSyncEffects.add(eff.type);

      // Invariant 7 OPGEN_AND_EPOCH_MONOTONICITY_AND_EFFECT_FENCING
      assert.ok(ns.opGen >= s.opGen, `opGen regressed (${s.opGen} -> ${ns.opGen}) on ${ev.type} from ${sk}`);
      assert.ok(ns.tagEpoch >= s.tagEpoch, `tagEpoch regressed (${s.tagEpoch} -> ${ns.tagEpoch}) on ${ev.type} from ${sk}`);
      for (const eff of fx) {
        if (ASYNC_OP_EFFECTS.has(eff.type)) {
          assert.equal(eff.opGen, ns.opGen, `effect ${eff.type} opGen must match ns.opGen (${sk} via ${ev.type})`);
          assert.equal(ns.opGen, s.opGen + 1, `effect ${eff.type} must advance opGen by 1 (${sk} via ${ev.type})`);
        }
        if (eff.type === "start_apply") {
          assert.equal(s.phase, "pulling", `start_apply only allowed from pulling (${sk} via ${ev.type})`);
        }
        if (eff.type === "start_fetch") {
          assert.equal(ns.hasVm, true, `start_fetch requires ns.hasVm=true (${sk} via ${ev.type})`);
          assert.equal(ns.joinSettled, true, `start_fetch requires ns.joinSettled=true (${sk} via ${ev.type})`);
        }
        // Invariant 3 NO_COMMIT_OVER_UNCONVERGED_DISK
        if (eff.type === "start_commit") {
          assert.equal(s.hasVm, true, `NO_COMMIT_OVER_UNCONVERGED_DISK hasVm=false (${sk})`);
          assert.equal(s.joinSettled, true, `NO_COMMIT_OVER_UNCONVERGED_DISK joinSettled=false (${sk})`);
          assert.equal(s.waitingLiveUnknown, false, `NO_COMMIT_OVER_UNCONVERGED_DISK waitingLiveUnknown=true (${sk})`);
          assert.equal(s.dirtyDiskPending, false, `NO_COMMIT_OVER_UNCONVERGED_DISK dirtyDiskPending=true (${sk})`);
        }
      }

      // Invariant 5 LOCAL_WRITES_NEVER_SILENTLY_DROPPED
      if ((ev.type === "local_dirty" || ev.type === "editor_save") && s.phase !== "stopped") {
        const committed = ns.phase === "committing" && fx.some((e) => e.type === "start_commit");
        assert.ok(res.postpone === true || committed, `LOCAL_WRITES_NEVER_SILENTLY_DROPPED violated on ${ev.type} from ${sk}`);
      }

      // Invariant 6 NO_POSTPONE_IN_COMMIT_ACCEPTING (proves zero infinite mailbox replay loops)
      if (canAcceptCommit(s)) {
        assert.equal(res.postpone, false, `NO_POSTPONE_IN_COMMIT_ACCEPTING violated by ${ev.type} from ${sk}`);
      }

      // Failed pull/apply MUST keep dirtyDiskPending=true so stale local writes cannot commit over failed sync
      if ((ev.type === "fetch_failed" && s.phase === "pulling") || (ev.type === "apply_failed" && s.phase === "applying")) {
        if (ns.phase === "error") {
          assert.equal(ns.dirtyDiskPending, true, `${ev.type} entering error must set dirtyDiskPending=true (${sk})`);
        }
      }

      const canonNext = canonicalizeCodeSyncState(ns);
      const nk = codeSyncStateKey(canonNext);
      if (!visited.has(nk)) {
        visited.set(nk, canonNext);
        revAdjActive.set(nk, new Set());
        queue.push(canonNext);
      }
      if (s.phase !== "stopped" && ns.phase !== "stopped" && ev.type !== "stop" && ev.type !== "start") {
        revAdjActive.get(nk).add(sk);
      }
    }
  }

  // Verify every phase in CODE_SYNC_PHASES is genuinely reachable
  for (const phase of CODE_SYNC_PHASES) {
    assert.ok(phaseCounts[phase] > 0, `Expected code_sync phase ${phase} to be reachable in BFS`);
  }

  // Invariant 8 LIVENESS_EVENTUAL_CONVERGED (active-only reverse BFS, zero stop/start cheating)
  const distToConverged = new Map();
  const revQueue = [];
  for (const [k, s] of visited.entries()) {
    if (s.phase === "converged") {
      distToConverged.set(k, 0);
      revQueue.push(k);
    }
  }
  let maxDistToConverged = 0;
  for (let i = 0; i < revQueue.length; i += 1) {
    const cur = revQueue[i];
    const nextDist = distToConverged.get(cur) + 1;
    for (const prev of revAdjActive.get(cur) || []) {
      if (!distToConverged.has(prev)) {
        distToConverged.set(prev, nextDist);
        if (nextDist > maxDistToConverged) maxDistToConverged = nextDist;
        revQueue.push(prev);
      }
    }
  }

  const deadlocks = [];
  for (const [k, s] of visited.entries()) {
    if (s.phase !== "stopped" && !distToConverged.has(k)) deadlocks.push(k);
  }
  assert.deepEqual(deadlocks, [], `LIVENESS_EVENTUAL_CONVERGED found trap/deadlock states (${deadlocks.join(", ")})`);
  // Strict 1-to-1 effect-handler parity between FSM emissions and code_sync_engine handlers
  assert.deepEqual([...seenCodeSyncEffects].sort(), [...CODE_SYNC_EFFECT_TYPES].sort(), "Every emitted code_sync effect must match CODE_SYNC_EFFECT_TYPES 1-to-1");
  assert.deepEqual([...CODE_SYNC_EFFECT_TYPES].sort(), [...CODE_SYNC_EFFECT_HANDLER_KEYS].sort(), "CODE_SYNC_EFFECT_TYPES must match real CODE_SYNC_EFFECT_HANDLER_KEYS 1-to-1");

  console.log(
    `[gen_statem_model_check] code_sync_fsm proved ${visited.size} reachable abstract states, ${totalEdges} transitions, ${staleGenChecks} stale/future-opGen checks, maxDistToConverged=${maxDistToConverged}, phases=${JSON.stringify(phaseCounts)}`
  );
});

test("createCodeSyncMailbox enforces strict FIFO postpone replay, re-entrant serialization, MAX_POSTPONED bound, and stop cleanup", () => {
  const startedCommits = [];
  const dropped = [];
  let reentrantDispatched = false;

  const mb = createCodeSyncMailbox({
    onPostponeDropped: (ev, reason) => dropped.push({ type: ev.type, id: ev.payload?.id ?? null, reason }),
    runEffect: (eff) => {
      if (eff.type === "start_commit") {
        startedCommits.push({ kind: eff.kind, id: eff.payload?.id ?? null, opGen: eff.opGen });
        if (!reentrantDispatched && eff.payload?.id === "save-1") {
          reentrantDispatched = true;
          // Re-entrant dispatch inside runEffect must queue strictly FIFO and postpone while committing
          mb.dispatch({ type: "editor_save", payload: { id: "save-reentrant" } });
        }
      }
    },
  });

  mb.dispatch({ type: "start", hasVm: true });
  assert.equal(mb.getState().phase, "join_settling");

  // Postpone 3 local events while join_settling
  mb.dispatch({ type: "editor_save", payload: { id: "save-1" } });
  mb.dispatch({ type: "local_dirty", payload: { id: "dirty-2" } });
  mb.dispatch({ type: "editor_save", payload: { id: "save-3" } });
  assert.equal(mb.getPostponedCount(), 3);
  assert.equal(startedCommits.length, 0);

  // Transition to converged replays FIFO so save-1 enters committing while dirty-2, save-3, and save-reentrant postpone in FIFO order
  mb.dispatch({ type: "join_settled", opGen: mb.getState().opGen, outcome: "converged" });
  assert.equal(mb.getState().phase, "committing");
  assert.deepEqual(startedCommits.map((c) => c.id), ["save-1"]);
  assert.equal(mb.getPostponedCount(), 3);

  // Drain all remaining postponed events one commit_done at a time and verify exact FIFO order
  for (const expectedId of ["dirty-2", "save-3", "save-reentrant"]) {
    mb.dispatch({ type: "commit_done", opGen: mb.getState().opGen, needSync: false });
    assert.equal(mb.getState().phase, "committing");
    assert.equal(startedCommits[startedCommits.length - 1].id, expectedId);
  }
  mb.dispatch({ type: "commit_done", opGen: mb.getState().opGen, needSync: false });
  assert.equal(mb.getState().phase, "converged");
  assert.equal(mb.getPostponedCount(), 0);
  assert.deepEqual(startedCommits.map((c) => c.id), ["save-1", "dirty-2", "save-3", "save-reentrant"]);

  // Verify RT2 P1-2 postponed save replays IMMEDIATELY when entering clean error (before any new save can cut ahead!)
  mb.dispatch({ type: "need_sync", peerId: "peer-1" });
  mb.dispatch({ type: "fetch_done", opGen: mb.getState().opGen, skipped: false });
  assert.equal(mb.getState().phase, "applying");
  mb.dispatch({ type: "editor_save", payload: { id: "save-S1" } });
  assert.equal(mb.getPostponedCount(), 1);
  mb.dispatch({ type: "apply_done", opGen: mb.getState().opGen, postApplyError: { code: "compile", detail: "err" } });
  assert.equal(mb.getState().phase, "committing", "Clean error transition must immediately replay postponed save-S1");
  assert.equal(startedCommits[startedCommits.length - 1].id, "save-S1");
  mb.dispatch({ type: "editor_save", payload: { id: "save-S2" } });
  mb.dispatch({ type: "commit_done", opGen: mb.getState().opGen, needSync: false });
  assert.equal(startedCommits[startedCommits.length - 1].id, "save-S2");
  mb.dispatch({ type: "commit_done", opGen: mb.getState().opGen, needSync: false });
  assert.equal(mb.getState().phase, "converged");

  // Verify local_dirty coalescing + editor_save preservation under MAX_POSTPONED overflow + throwing effect isolation
  mb.dispatch({ type: "need_sync", peerId: "peer-1" });
  assert.equal(mb.getState().phase, "pulling");
  mb.dispatch({ type: "editor_save", payload: { id: "keep-save" } });
  for (let i = 0; i < 10; i += 1) {
    mb.dispatch({ type: "local_dirty", rescan: i === 0, payload: { id: `dirty-coalesce-${i}` } });
  }
  assert.equal(mb.getPostponedCount(), 2, "Multiple local_dirty events must coalesce into a single postponed entry");
  assert.equal(dropped.filter((d) => d.reason === "coalesced").length, 9);
  for (let i = 0; i < MAX_POSTPONED + 3; i += 1) {
    mb.dispatch({ type: "editor_save", payload: { id: `burst-save-${i}` } });
  }
  assert.equal(mb.getPostponedCount(), MAX_POSTPONED);
  // local_dirty must be evicted BEFORE any editor_save
  assert.equal(dropped.find((d) => d.reason === "overflow")?.type, "local_dirty");

  mb.dispatch({ type: "stop" });
  assert.equal(mb.getState().phase, "stopped");
  assert.equal(mb.getPostponedCount(), 0);
  assert.equal(dropped.filter((d) => d.reason === "stopped").length, MAX_POSTPONED);

  // Throwing effect must not skip subsequent effects in the same step
  const ranEffects = [];
  const mbThrow = createCodeSyncMailbox({
    runEffect: (eff) => {
      ranEffects.push(eff.type);
      if (eff.type === "abort_fetch") throw new Error("boom");
    },
  });
  mbThrow.dispatch({ type: "start", hasVm: true });
  mbThrow.dispatch({ type: "stop" });
  assert.ok(ranEffects.includes("abort_fetch") && ranEffects.includes("clear_timers"), "Subsequent effects must still run after a throwing effect");
});
