// Multi-pass percent-decoding convergence helper with explicit per-site
// malformed and non-converged semantics (fail-closed or fail-open as required).

function resolveFallback(handler, current) {
  return typeof handler === "function" ? handler(current) : handler;
}

// Runs predicate(raw) and up to maxPasses iterative decodeURIComponent steps.
// Stops immediately if predicate returns a truthy hit (or throws).
// When decoding fails or fails to converge, returns/invokes onMalformed / onUnconverged.
export function decodePathConvergent(
  rawPath,
  predicate,
  {
    maxPasses = 4,
    onMalformed = true,
    onUnconverged = true,
    extraConvergenceProbe = true,
  } = {}
) {
  const initialHit = predicate(rawPath);
  if (initialHit) return initialHit;

  let current = rawPath;
  let converged = false;
  for (let pass = 0; pass < maxPasses; pass++) {
    let next;
    try {
      next = decodeURIComponent(current);
    } catch {
      return resolveFallback(onMalformed, current);
    }
    const hit = predicate(next);
    if (hit) return hit;
    if (next === current) {
      converged = true;
      break;
    }
    current = next;
  }

  if (!converged) {
    if (!extraConvergenceProbe) {
      return resolveFallback(onUnconverged, current);
    }
    let probe;
    try {
      probe = decodeURIComponent(current);
    } catch {
      return resolveFallback(onMalformed, current);
    }
    if (probe !== current) {
      return resolveFallback(onUnconverged, current);
    }
  }

  return false;
}

export function stripQueryAndHash(rawPath) {
  return String(rawPath || "").split("?")[0].split("#")[0];
}
