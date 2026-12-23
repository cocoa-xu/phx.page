// Pure OTP gen_statem finite state machine and serialized FIFO mailbox for
// cluster code synchronization. Zero I/O and zero timer dependencies so every
// transition can be exhaustively model checked.

export const CODE_SYNC_PHASES = Object.freeze([
  "stopped", "no_vm", "join_settling", "waiting_live", "pulling",
  "applying", "converged", "committing", "tag_switching", "error",
]);

export const CODE_SYNC_EFFECT_TYPES = Object.freeze([
  "abort_fetch", "clear_timers", "arm_heartbeat", "begin_join_settle", "evaluate_join",
  "start_fetch", "start_apply", "start_commit", "start_tag_switch",
  "update_tag_switch_target", "finish_tag_switch", "announce", "announce_error", "retry_eval",
]);

export const MAX_POSTPONED = 64;

const PHASE_SET = new Set(CODE_SYNC_PHASES);
const POSTPONE_LOCAL_PHASES = new Set([
  "no_vm", "join_settling", "waiting_live", "pulling", "applying", "committing", "tag_switching",
]);
const PENDING_SYNC_PHASES = new Set([
  "no_vm", "join_settling", "pulling", "applying", "committing", "tag_switching",
]);

const ok = (state, effects = [], postpone = false) => ({ state, effects, postpone });
const noop = (state) => ({ state, effects: [], postpone: false });
const copyErr = (err, fallback) => (err ? { ...err } : { code: fallback, detail: fallback });

export function createInitialCodeSyncFsmState(opts = {}) {
  return {
    phase: PHASE_SET.has(opts?.phase) ? opts.phase : "stopped",
    opGen: Number.isSafeInteger(opts?.opGen) && opts.opGen >= 0 ? opts.opGen : 0,
    tagEpoch: Number.isSafeInteger(opts?.tagEpoch) && opts.tagEpoch >= 0 ? opts.tagEpoch : 0,
    hasVm: Boolean(opts?.hasVm),
    joinSettled: Boolean(opts?.joinSettled),
    waitingLiveUnknown: Boolean(opts?.waitingLiveUnknown),
    dirtyDiskPending: Boolean(opts?.dirtyDiskPending),
    pendingTagSwitch: typeof opts?.pendingTagSwitch === "string" && opts.pendingTagSwitch ? opts.pendingTagSwitch : null,
    lastError: opts?.lastError ? { ...opts.lastError } : null,
  };
}

export function canUseCrdt(state) {
  return Boolean(
    state &&
    (state.phase === "converged" || state.phase === "committing") &&
    state.hasVm && state.joinSettled && !state.waitingLiveUnknown
  );
}

export function canAcceptCommit(state) {
  return Boolean(
    state &&
    (state.phase === "converged" ||
      (state.phase === "error" && state.hasVm && state.joinSettled && !state.waitingLiveUnknown && !state.dirtyDiskPending))
  );
}

export function stepCodeSyncFsm(state, event) {
  if (!state || !event || typeof event.type !== "string") return noop(state);
  const { type } = event, { phase } = state;
  const go = (patch, effects = [], postpone = false) => ok({ ...state, ...patch }, effects, postpone);
  const startPull = (extraPatch = {}, effExtra = {}) => {
    const opGen = state.opGen + 1;
    return go({ phase: "pulling", opGen, waitingLiveUnknown: false, dirtyDiskPending: false, lastError: null, ...extraPatch }, [
      ...(effExtra.abort ? [{ type: "abort_fetch" }] : []),
      ...(effExtra.announce ? [{ type: "announce" }] : []),
      { type: "start_fetch", opGen, peerId: effExtra.peerId ?? null, sourceHint: effExtra.sourceHint ?? null },
    ]);
  };
  const finishSwitch = (targetTag, opGen, extraPatch = {}, withAbort = false) => {
    const base = { opGen, joinSettled: false, waitingLiveUnknown: false, dirtyDiskPending: false, pendingTagSwitch: null, lastError: null, ...extraPatch };
    const pre = withAbort ? [{ type: "abort_fetch" }] : [];
    return state.hasVm
      ? go({ ...base, phase: "join_settling" }, [...pre, { type: "finish_tag_switch", targetTag }, { type: "begin_join_settle", opGen }])
      : go({ ...base, phase: "no_vm" }, [...pre, { type: "finish_tag_switch", targetTag }]);
  };

  if (type === "stop") {
    return go(
      { phase: "stopped", opGen: state.opGen + 1, joinSettled: false, waitingLiveUnknown: false, dirtyDiskPending: false, pendingTagSwitch: null, lastError: null },
      [{ type: "abort_fetch" }, { type: "clear_timers" }]
    );
  }
  if (type === "start") {
    if (phase !== "stopped") return noop(state);
    const hasVm = event.hasVm !== undefined ? Boolean(event.hasVm) : state.hasVm, opGen = state.opGen + 1;
    const base = { opGen, hasVm, joinSettled: false, waitingLiveUnknown: false, dirtyDiskPending: false, pendingTagSwitch: null, lastError: null };
    return hasVm
      ? go({ ...base, phase: "join_settling" }, [{ type: "begin_join_settle", opGen }, { type: "arm_heartbeat" }])
      : go({ ...base, phase: "no_vm" }, [{ type: "arm_heartbeat" }]);
  }
  if (type === "vm_ready") {
    if (phase === "stopped") return state.hasVm ? noop(state) : go({ hasVm: true });
    if (phase !== "no_vm") return noop(state);
    if (!state.joinSettled) {
      const opGen = state.opGen + 1;
      return go({ phase: "join_settling", opGen, hasVm: true, lastError: null }, [{ type: "begin_join_settle", opGen }]);
    }
    if (state.waitingLiveUnknown) return go({ phase: "waiting_live", hasVm: true, lastError: null }, [{ type: "evaluate_join" }]);
    return startPull({ hasVm: true });
  }
  if (type === "vm_not_ready") {
    if (event.opGen !== undefined && event.opGen !== state.opGen) return noop(state);
    if (phase === "stopped") return state.hasVm ? go({ hasVm: false }) : noop(state);
    if (phase === "tag_switching") {
      const targetTag = state.pendingTagSwitch;
      return go(
        { phase: "no_vm", opGen: state.opGen + 1, hasVm: false, joinSettled: false, waitingLiveUnknown: false, dirtyDiskPending: false, pendingTagSwitch: null, lastError: null },
        [{ type: "abort_fetch" }, { type: "finish_tag_switch", targetTag }]
      );
    }
    return go({ phase: "no_vm", opGen: state.opGen + 1, hasVm: false, dirtyDiskPending: state.joinSettled ? true : state.dirtyDiskPending, pendingTagSwitch: null, lastError: null }, [{ type: "abort_fetch" }]);
  }
  if (type === "tag_changed") {
    const opGen = state.opGen + 1, tagEpoch = state.tagEpoch + 1;
    const targetTag = typeof event.targetTag === "string" && event.targetTag ? event.targetTag : null;
    if (phase === "stopped") return go({ opGen, tagEpoch, pendingTagSwitch: null }, [{ type: "abort_fetch" }]);
    if (phase === "tag_switching") {
      const nextTarget = targetTag || state.pendingTagSwitch;
      return go({ opGen, tagEpoch, pendingTagSwitch: nextTarget }, [{ type: "update_tag_switch_target", opGen, targetTag: nextTarget }]);
    }
    if (event.flushFirst && targetTag) {
      return go(
        { phase: "tag_switching", opGen, tagEpoch, joinSettled: false, waitingLiveUnknown: false, dirtyDiskPending: false, pendingTagSwitch: targetTag, lastError: null },
        [{ type: "abort_fetch" }, { type: "start_tag_switch", opGen, targetTag }]
      );
    }
    return finishSwitch(targetTag, opGen, { tagEpoch }, true);
  }
  if (type === "tag_switch_done") {
    if (phase !== "tag_switching" || event.opGen !== state.opGen) return noop(state);
    return finishSwitch(state.pendingTagSwitch, state.opGen + 1);
  }
  if (type === "join_settled") {
    if (event.opGen !== undefined && event.opGen !== state.opGen) return noop(state);
    if (phase === "no_vm") {
      const patch = { joinSettled: true };
      if (event.outcome === "waiting_live") patch.waitingLiveUnknown = true;
      else if (event.outcome === "need_sync") patch.dirtyDiskPending = true;
      const unchanged = state.joinSettled && (patch.waitingLiveUnknown ? state.waitingLiveUnknown : true) && (patch.dirtyDiskPending ? state.dirtyDiskPending : true);
      return unchanged ? noop(state) : go(patch);
    }
    if (phase !== "join_settling" && phase !== "waiting_live") return noop(state);
    if (event.outcome === "waiting_live") return go({ phase: "waiting_live", joinSettled: true, waitingLiveUnknown: true, lastError: null });
    if (!state.hasVm) return go({ phase: "no_vm", joinSettled: true, waitingLiveUnknown: false, dirtyDiskPending: true });
    if (event.outcome === "need_sync" || state.dirtyDiskPending) return startPull({ joinSettled: true }, { peerId: event.peerId, sourceHint: event.sourceHint });
    return go({ phase: "converged", joinSettled: true, waitingLiveUnknown: false, dirtyDiskPending: false, lastError: null });
  }
  if (type === "live_unknown") {
    if (phase === "no_vm") return go({ joinSettled: true, waitingLiveUnknown: true });
    if (phase === "join_settling" || phase === "waiting_live" || phase === "converged" || phase === "error") {
      return go({ phase: "waiting_live", joinSettled: true, waitingLiveUnknown: true, lastError: null });
    }
    return noop(state);
  }
  if (type === "need_sync") {
    if (phase === "stopped") return noop(state);
    if (PENDING_SYNC_PHASES.has(phase) || !state.hasVm || !state.joinSettled) return state.dirtyDiskPending ? noop(state) : go({ dirtyDiskPending: true });
    return startPull({}, { peerId: event.peerId, sourceHint: event.sourceHint });
  }
  if (type === "fetch_done") {
    if (phase !== "pulling" || event.opGen !== state.opGen) return noop(state);
    if (state.dirtyDiskPending) return startPull();
    if (event.skipped) return go({ phase: "converged", waitingLiveUnknown: false, lastError: null });
    const opGen = state.opGen + 1;
    return go({ phase: "applying", opGen, lastError: null }, [{ type: "start_apply", opGen }]);
  }
  if (type === "fetch_failed") {
    if (phase !== "pulling" || event.opGen !== state.opGen) return noop(state);
    if (state.dirtyDiskPending) return startPull();
    if (event.noCandidates) return go({ phase: "waiting_live", waitingLiveUnknown: true, dirtyDiskPending: true, lastError: null });
    return go({ phase: "error", dirtyDiskPending: true, lastError: copyErr(event.error, "fetch_failed") }, [{ type: "announce_error" }]);
  }
  if (type === "apply_done") {
    if (phase !== "applying" || event.opGen !== state.opGen) return noop(state);
    if (state.dirtyDiskPending) return startPull({}, { announce: true });
    if (event.postApplyError) return go({ phase: "error", lastError: { ...event.postApplyError } }, [{ type: "announce" }]);
    return go({ phase: "converged", waitingLiveUnknown: false, lastError: null }, [{ type: "announce" }]);
  }
  if (type === "apply_requeue") {
    return phase === "applying" && event.opGen === state.opGen ? startPull() : noop(state);
  }
  if (type === "apply_failed") {
    if (phase !== "applying" || event.opGen !== state.opGen) return noop(state);
    if (event.vmNotReady) return go({ phase: "no_vm", opGen: state.opGen + 1, hasVm: false, dirtyDiskPending: true, lastError: null });
    if (event.aborted) return go({ phase: "waiting_live", waitingLiveUnknown: false, dirtyDiskPending: true, lastError: null });
    return go({ phase: "error", dirtyDiskPending: true, lastError: copyErr(event.error, "apply_failed") }, [{ type: "announce_error" }]);
  }
  if (type === "local_dirty" || type === "editor_save") {
    if (phase === "stopped") return noop(state);
    if (POSTPONE_LOCAL_PHASES.has(phase)) return ok(state, [], true);
    if (canAcceptCommit(state)) {
      const opGen = state.opGen + 1;
      return go({ phase: "committing", opGen, lastError: null }, [{ type: "start_commit", opGen, kind: type, rescan: event.rescan, payload: event.payload ?? null }]);
    }
    return ok(state, [], true);
  }
  if (type === "commit_done") {
    if (phase !== "committing" || event.opGen !== state.opGen) return noop(state);
    return state.dirtyDiskPending || event.needSync ? startPull() : go({ phase: "converged", lastError: null });
  }
  if (type === "commit_failed") {
    if (phase !== "committing" || event.opGen !== state.opGen) return noop(state);
    if (event.vmNotReady) return go({ phase: "no_vm", opGen: state.opGen + 1, hasVm: false, dirtyDiskPending: true, lastError: null });
    return go({ phase: "error", lastError: copyErr(event.error, "commit_failed") }, [{ type: "announce_error" }]);
  }
  if (type === "rebase_verified") {
    if (phase === "stopped" || phase === "tag_switching") return noop(state);
    if (phase === "no_vm" || phase === "join_settling") return event.needSync || event.awaitingManifest ? go({ dirtyDiskPending: true }) : noop(state);
    if (event.awaitingManifest) return go({ phase: "waiting_live", opGen: state.opGen + 1, waitingLiveUnknown: false, dirtyDiskPending: true, lastError: null }, [{ type: "abort_fetch" }]);
    if (event.needSync) {
      if (phase === "applying" || phase === "committing" || !state.hasVm || !state.joinSettled) return state.dirtyDiskPending ? noop(state) : go({ dirtyDiskPending: true });
      return startPull({}, { abort: true, peerId: event.peerId, sourceHint: event.sourceHint });
    }
    if ((phase === "waiting_live" || phase === "error") && state.hasVm && state.joinSettled) {
      return go({ phase: "converged", waitingLiveUnknown: false, dirtyDiskPending: false, lastError: null });
    }
    return noop(state);
  }
  if (type === "retry") {
    if (phase === "stopped") return noop(state);
    if (phase === "converged") return go({ lastError: null }, [{ type: "announce" }]);
    if (phase === "no_vm") return go({ lastError: null }, [{ type: "retry_eval" }]);
    if (phase !== "error" && phase !== "waiting_live") return noop(state);
    if (!state.hasVm) return go({ phase: "no_vm", lastError: null }, [{ type: "retry_eval" }]);
    if (!state.joinSettled) {
      const opGen = state.opGen + 1;
      return go({ phase: "join_settling", opGen, lastError: null }, [{ type: "begin_join_settle", opGen }]);
    }
    if (event.needSync || state.dirtyDiskPending) return startPull();
    if (event.waitingLive) return go({ phase: "waiting_live", waitingLiveUnknown: true, lastError: null }, [{ type: "evaluate_join" }]);
    return go({ phase: "converged", waitingLiveUnknown: false, dirtyDiskPending: false, lastError: null }, [{ type: "announce" }]);
  }
  return noop(state);
}

export function createCodeSyncMailbox({ initialState = null, runEffect = null, onTransition = null, onPostponeDropped = null } = {}) {
  let state = initialState ? createInitialCodeSyncFsmState(initialState) : createInitialCodeSyncFsmState();
  const queue = [], postponed = [];
  let draining = false;

  function enqueuePostponed(ev) {
    if (ev.type === "local_dirty") {
      const idx = postponed.findIndex((p) => p.type === "local_dirty");
      if (idx >= 0) {
        const old = postponed[idx];
        const mergedRescan = Boolean(old.rescan || ev.rescan);
        postponed[idx] = { ...ev, rescan: mergedRescan };
        if (typeof onPostponeDropped === "function") try { onPostponeDropped(old, "coalesced"); } catch {}
        return;
      }
    }
    if (postponed.length >= MAX_POSTPONED) {
      const dropIdx = postponed.findIndex((p) => p.type !== "editor_save");
      const [dropped] = postponed.splice(dropIdx >= 0 ? dropIdx : 0, 1);
      if (typeof onPostponeDropped === "function") try { onPostponeDropped(dropped, "overflow"); } catch {}
    }
    postponed.push(ev);
  }

  function dispatch(event) {
    if (!event || typeof event.type !== "string") return state;
    queue.push(event);
    if (draining) return state;
    draining = true;
    try {
      while (queue.length > 0) {
        const ev = queue.shift(), prev = state, step = stepCodeSyncFsm(prev, ev);
        state = step.state;
        if (step.postpone) enqueuePostponed(ev);
        if (state.phase === "stopped" && postponed.length > 0) {
          const cleared = postponed.splice(0, postponed.length);
          if (typeof onPostponeDropped === "function") for (const item of cleared) try { onPostponeDropped(item, "stopped"); } catch {}
        }
        if (prev !== state && typeof onTransition === "function") try { onTransition(prev, state, ev); } catch {}
        if (Array.isArray(step.effects) && step.effects.length > 0 && typeof runEffect === "function") {
          for (const eff of step.effects) try { runEffect(eff, state); } catch {}
        }
        if (!canAcceptCommit(prev) && canAcceptCommit(state) && postponed.length > 0) {
          queue.unshift(...postponed.splice(0, postponed.length));
        }
      }
    } finally {
      draining = false;
    }
    return state;
  }

  return {
    dispatch,
    getState: () => state,
    getPostponedCount: () => postponed.length,
    getPostponedSnapshot: () => postponed.map((e) => ({ type: e.type, id: e.payload?.id ?? null })),
    canUseCrdt: () => canUseCrdt(state),
    canAcceptCommit: () => canAcceptCommit(state),
  };
}
