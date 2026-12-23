// Pure OTP gen_statem for boot and cluster PostgreSQL 17 lifecycle phases,
// generation-fenced OPFS deferral binding, and IDE compatibility controller.

export const PG_PHASES = Object.freeze([
  "none", "enrollment_pending", "deferred_waiting", "attaching", "remote", "local_starting", "local",
]);

export const PG_EFFECT_TYPES = Object.freeze([
  "clear_hard_timer", "clear_grace_timer", "arm_hard_timer", "arm_grace_timer",
  "park_preview", "clear_join_pg_preboot", "reveal_preview", "drain_slot_env", "start_local_pg_fallback",
]);

export function createInitialClusterPgState(bootGen = 0) {
  return Object.freeze({
    phase: "none", bootGen: Number.isInteger(bootGen) && bootGen >= 0 ? bootGen : 0,
    enrollmentPending: false, enrollmentConnected: false, meshRosterSeen: false,
    localPgRunning: false, previewParked: false, slotEnvHeld: false, hardTimerArmed: false, graceTimerArmed: false,
  });
}

export const canDeferClusterPg = ({ enrollmentPending, usePgPreboot, canHotRebindPg, hasExistingDbEngine } = {}) =>
  Boolean(enrollmentPending && usePgPreboot && canHotRebindPg && !hasExistingDbEngine);

const nextState = (state, patch) => Object.freeze({ ...state, ...patch });
const IDLE = { previewParked: false, slotEnvHeld: false, hardTimerArmed: false, graceTimerArmed: false };
const PARKED_NO_TIMERS = { previewParked: true, slotEnvHeld: true, hardTimerArmed: false, graceTimerArmed: false };
const clearTimerEffects = (s, fx) => { if (s.hardTimerArmed) fx.push({ type: "clear_hard_timer" }); if (s.graceTimerArmed) fx.push({ type: "clear_grace_timer" }); };

export function stepClusterPgFsm(state, event) {
  const noop = { state, effects: [] };
  if (!event || typeof event !== "object" || typeof event.type !== "string") return noop;
  const { type } = event, go = (patch, effects = []) => ({ state: nextState(state, patch), effects });
  if (type === "boot_reset") {
    const nextGen = event.bootGen;
    if (!Number.isInteger(nextGen) || nextGen <= state.bootGen) return noop;
    const fx = [];
    clearTimerEffects(state, fx);
    if (event.preserveStartupEnrollment === true && state.bootGen === 0 && state.phase === "enrollment_pending") {
      return {
        state: nextState(createInitialClusterPgState(nextGen), {
          phase: "enrollment_pending", enrollmentPending: true,
          enrollmentConnected: state.enrollmentConnected, meshRosterSeen: state.meshRosterSeen,
        }),
        effects: fx,
      };
    }
    fx.push({ type: "clear_join_pg_preboot" });
    return { state: createInitialClusterPgState(nextGen), effects: fx };
  }
  if (event.bootGen !== undefined && event.bootGen !== state.bootGen) return noop;

  const g = state.bootGen, { phase } = state;
  if (type === "enrollment_started") {
    const pending = Boolean(event.wantsPg) && !Boolean(event.isDbRole);
    if (phase === "none" || phase === "enrollment_pending") {
      return go({ phase: pending ? "enrollment_pending" : "none", enrollmentPending: pending, enrollmentConnected: false, meshRosterSeen: false });
    }
    return phase === "deferred_waiting" ? go({ enrollmentPending: pending }) : noop;
  }
  if (type === "enrollment_failed") {
    if (phase === "enrollment_pending") return go({ phase: "none", enrollmentPending: false, enrollmentConnected: false, meshRosterSeen: false });
    if (phase === "deferred_waiting") {
      const fx = []; clearTimerEffects(state, fx);
      fx.push({ type: "start_local_pg_fallback", reason: String(event.reason || "enrollment-failed"), bootGen: g });
      return go({ ...PARKED_NO_TIMERS, phase: "local_starting", enrollmentPending: false }, fx);
    }
    return state.enrollmentPending ? go({ enrollmentPending: false }) : noop;
  }
  if (type === "enrollment_connected") return (phase === "enrollment_pending" || phase === "deferred_waiting" || phase === "attaching") && !state.enrollmentConnected ? go({ enrollmentConnected: true }) : noop;
  if (type === "mesh_roster_seen") {
    const hasProvider = Boolean(event.hasProvider);
    if (phase === "enrollment_pending") return go({ meshRosterSeen: !hasProvider });
    if (phase !== "deferred_waiting") return noop;
    const fx = [];
    if (hasProvider) { if (state.graceTimerArmed) fx.push({ type: "clear_grace_timer" }); return go({ meshRosterSeen: true, graceTimerArmed: false }, fx); }
    if (!state.graceTimerArmed) fx.push({ type: "arm_grace_timer", bootGen: g });
    return go({ meshRosterSeen: true, graceTimerArmed: true }, fx);
  }
  if (type === "opfs_seed_decide") {
    if (phase !== "none" && phase !== "enrollment_pending") return noop;
    if (canDeferClusterPg({ ...event, enrollmentPending: state.enrollmentPending })) {
      const armGrace = Boolean(state.meshRosterSeen);
      const fx = [{ type: "park_preview", bootGen: g }, { type: "arm_hard_timer", bootGen: g }];
      if (armGrace) fx.push({ type: "arm_grace_timer", bootGen: g });
      return go({ phase: "deferred_waiting", localPgRunning: false, previewParked: true, slotEnvHeld: true, hardTimerArmed: true, graceTimerArmed: armGrace }, fx);
    }
    return phase === "enrollment_pending" || state.enrollmentPending ? go({ phase: "none", enrollmentPending: false }) : noop;
  }
  if (type === "opfs_local_pg_started") {
    return (phase !== "none" && phase !== "enrollment_pending" && phase !== "local") || (phase === "local" && state.localPgRunning)
      ? noop : go({ ...IDLE, phase: "local", enrollmentPending: false, localPgRunning: true });
  }
  if (type === "pg_attach_start") {
    if (phase === "attaching" || phase === "local_starting") return noop;
    const fx = [], keepParked = phase === "deferred_waiting";
    clearTimerEffects(state, fx);
    return go({ phase: "attaching", previewParked: keepParked, slotEnvHeld: keepParked, hardTimerArmed: false, graceTimerArmed: false }, fx);
  }
  if (type === "pg_attach_ok") {
    if (phase !== "attaching" && phase !== "deferred_waiting" && phase !== "local_starting") return noop;
    const fx = [];
    clearTimerEffects(state, fx);
    if (state.previewParked) fx.push({ type: "reveal_preview", bootGen: g });
    if (state.slotEnvHeld) fx.push({ type: "drain_slot_env", bootGen: g });
    return go({ ...IDLE, phase: "remote", enrollmentPending: false, localPgRunning: false }, fx);
  }
  if (type === "pg_attach_failed") {
    if (phase !== "attaching") return noop;
    return state.previewParked
      ? go({ phase: "deferred_waiting", previewParked: true, slotEnvHeld: true, hardTimerArmed: true, graceTimerArmed: false }, [{ type: "arm_hard_timer", bootGen: g }])
      : go({ ...IDLE, phase: state.localPgRunning ? "local" : "none", enrollmentPending: false });
  }
  if (type === "grace_timeout" || type === "hard_timeout") {
    const isGrace = type === "grace_timeout";
    if (phase !== "deferred_waiting" || !(isGrace ? state.graceTimerArmed : state.hardTimerArmed)) return noop;
    const fx = [];
    clearTimerEffects(state, fx);
    fx.push({ type: "start_local_pg_fallback", reason: isGrace ? "no-pg-provider" : "hard-timeout", bootGen: g });
    return go({ ...PARKED_NO_TIMERS, phase: "local_starting", enrollmentPending: false }, fx);
  }
  if (type === "fallback_local_pg_done") {
    if (phase !== "local_starting") return noop;
    const hasRemote = Boolean(event.hasRemote), ok = !hasRemote && Boolean(event.ok), fx = [];
    if (state.previewParked) fx.push({ type: "reveal_preview", bootGen: g, isError: !hasRemote && !ok });
    if (state.slotEnvHeld) fx.push({ type: "drain_slot_env", bootGen: g });
    return go({ ...IDLE, phase: hasRemote ? "remote" : ok ? "local" : "none", enrollmentPending: false, localPgRunning: ok }, fx);
  }
  if (type === "local_pg_stopped") return state.localPgRunning ? go({ phase: phase === "local" ? "none" : phase, localPgRunning: false }) : noop;
  if (type === "pg_detached") {
    if (phase !== "remote") return noop;
    const localPgRunning = Boolean(event.localPgRunning);
    return go({ ...IDLE, phase: localPgRunning ? "local" : "none", localPgRunning });
  }
  return noop;
}

const activeBootBindings = new Map();
export function bindBootPgDeferral(bootGen, binding) {
  const gen = Number.isInteger(bootGen) ? bootGen : 0, token = Symbol("bootPgDeferral");
  activeBootBindings.set(gen, { token, bootGen: gen, ...binding });
  return { bootGen: gen, token };
}
export const unbindBootPgDeferral = (handle) => {
  if (handle && activeBootBindings.get(handle.bootGen)?.token === handle.token) activeBootBindings.delete(handle.bootGen);
};
export function getActiveBootPgDeferral() {
  let bestGen = -1, best = null;
  for (const [gen, entry] of activeBootBindings.entries()) if (gen >= bestGen) { bestGen = gen; best = entry; }
  return best;
}

export function createClusterPgPhaseController(ctx) {
  const s = ctx?.state || {}, base = createInitialClusterPgState(Number.isInteger(s.bootGen) && s.bootGen >= 0 ? s.bootGen : 0);
  let current = s.deferredClusterPgActive
    ? nextState(base, { phase: "deferred_waiting", enrollmentPending: Boolean(s.clusterPgEnrollmentPending), enrollmentConnected: Boolean(s.clusterEnrollmentConnected), previewParked: true, slotEnvHeld: true, hardTimerArmed: true })
    : s.remoteClusterPg ? nextState(base, { phase: "remote" })
    : s.localPgDaemonStarted ? nextState(base, { phase: "local", localPgRunning: true })
    : s.clusterPgEnrollmentPending ? nextState(base, { phase: "enrollment_pending", enrollmentPending: true, enrollmentConnected: Boolean(s.clusterEnrollmentConnected) })
    : base;
  const listeners = new Set();
  const syncCompat = (st) => ctx?.state && Object.assign(ctx.state, {
    clusterPgPhase: st, deferredClusterPgActive: st.phase === "deferred_waiting",
    clusterPgEnrollmentPending: st.enrollmentPending, clusterEnrollmentConnected: st.enrollmentConnected,
    localPgDaemonStarted: st.localPgRunning, clusterPgAttachInFlight: st.phase === "attaching",
  });
  syncCompat(current);
  const ctrl = {
    getState: () => current,
    hasEffectListeners: () => listeners.size > 0,
    addEffectListener: (fn) => (typeof fn === "function" ? (listeners.add(fn), () => listeners.delete(fn)) : () => {}),
    dispatch(event) {
      const prevState = current, res = stepClusterPgFsm(current, event);
      current = res.state; syncCompat(current);
      if (res.effects.length > 0) for (const fn of listeners) fn(res.effects, current, prevState);
      return { state: current, prevState, effects: res.effects };
    },
  };
  if (ctx?.state) ctx.state.clusterPgFsm = ctrl;
  return ctrl;
}

export const ensureClusterPgPhaseController = (ctx) =>
  ctx?.state?.clusterPgFsm?.dispatch ? ctx.state.clusterPgFsm : createClusterPgPhaseController(ctx);
