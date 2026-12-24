// ============================================================================
// Lazy-Loaded Browser Iroh Wasm Transport Loader (iroh 1.7 + iroh-tickets 1.0)
// ============================================================================
// Dynamically imported ONLY when the user enables Iroh (0 KB on default boot).
// Implements Unkernel's IrohLoader contract using public/vendor/iroh/phx_iroh_wasm.js.

const ONLINE_TIMEOUT_MS = 20_000;

let wasmModPromise = null;
let prevClosePromise = Promise.resolve();
let transportSeq = 0;

function redactUrlForDisplay(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
  } catch {
    return "";
  }
}

function sanitizeErrorText(err) {
  const raw = err instanceof Error ? err.message : String(err || "unknown error");
  return raw.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 180);
}

async function ensureIrohWasm() {
  if (!wasmModPromise) {
    wasmModPromise = import("../../../vendor/iroh/phx_iroh_wasm.js")
      .then(async (mod) => {
        await mod.default();
        return mod;
      })
      .catch((err) => {
        wasmModPromise = null;
        throw err;
      });
  }
  return wasmModPromise;
}

function createDegradedTransport(reason, relayDisplay) {
  return {
    get endpointId() {
      return "";
    },
    get relayURL() {
      return relayDisplay;
    },
    async openStream() {
      throw new Error(`Iroh unavailable (${reason})`);
    },
    async close() {},
  };
}

export async function loadIrohTransport(spec, { onEvent, log } = {}) {
  const transportId = ++transportSeq;
  const serviceCount = Array.isArray(spec?.services) ? spec.services.length : 0;
  const hasExitProxy = Boolean(spec?.exitProxyTicket);
  const customRelay = typeof spec?.relayURL === "string" ? spec.relayURL.trim() : "";
  const customRelayDisplay = redactUrlForDisplay(customRelay);

  const emitStatus = (status) => {
    try {
      onEvent?.({ type: "status", status: { ...status, transportId } });
    } catch {}
  };

  emitStatus({
    state: "starting",
    endpointId: "",
    relayURL: customRelayDisplay,
    serviceCount,
    hasExitProxy,
  });

  // Wait for any previous Iroh endpoint teardown so identical session EndpointIds never race on the relay
  try {
    await prevClosePromise;
  } catch {}

  let node;
  try {
    const mod = await ensureIrohWasm();
    node = await mod.PhxIrohNode.spawn(
      customRelay || undefined,
      typeof spec?.secretKeyHex === "string" && spec.secretKeyHex ? spec.secretKeyHex : undefined
    );
  } catch (err) {
    // Never brick VM boot or trigger snapshot restore fallback if Iroh Wasm fails offline
    const msg = sanitizeErrorText(err);
    log?.(`[iroh] Init failed (${msg}); VM booting with Iroh degraded`);
    emitStatus({
      state: "error",
      endpointId: "",
      relayURL: customRelayDisplay,
      serviceCount,
      hasExitProxy,
      error: msg,
    });
    return createDegradedTransport(msg, customRelayDisplay);
  }

  let closed = false;
  const endpointId = String(node.endpoint_id() || "");
  let currentRelay = redactUrlForDisplay(String(node.relay_url() || customRelay || ""));

  log?.(
    `[iroh] Endpoint bound (${endpointId.slice(0, 12)}..., services=${serviceCount}, exitProxy=${hasExitProxy ? "on" : "off"})`
  );
  emitStatus({
    state: "connecting",
    endpointId,
    relayURL: currentRelay,
    serviceCount,
    hasExitProxy,
  });

  // Bring home relay online in the background with a bounded timeout so unreachable relays surface as errors
  let onlineTimer = null;
  const onlineP = node.wait_online();
  const timeoutP = new Promise((_, rej) => {
    onlineTimer = setTimeout(() => rej(new Error(`Relay connection timed out after ${ONLINE_TIMEOUT_MS / 1000}s`)), ONLINE_TIMEOUT_MS);
  });
  void Promise.race([onlineP, timeoutP])
    .then((onlineRelay) => {
      if (onlineTimer) clearTimeout(onlineTimer);
      if (closed || !onlineRelay) return;
      currentRelay = redactUrlForDisplay(String(onlineRelay || node.relay_url() || customRelay || ""));
      log?.(`[iroh] Connected via relay ${currentRelay || "default"}`);
      emitStatus({
        state: "running",
        endpointId,
        relayURL: currentRelay,
        serviceCount,
        hasExitProxy,
      });
    })
    .catch((err) => {
      if (onlineTimer) clearTimeout(onlineTimer);
      if (closed) return;
      const msg = sanitizeErrorText(err);
      log?.(`[iroh] Relay connect error (${msg})`);
      emitStatus({
        state: "error",
        endpointId,
        relayURL: currentRelay,
        serviceCount,
        hasExitProxy,
        error: msg,
      });
    });
  // Observe late settlement of onlineP if timeoutP fired first
  onlineP.catch(() => {});

  return {
    get endpointId() {
      return endpointId;
    },
    get relayURL() {
      return currentRelay;
    },
    async openStream({ target, alpn, handshake }) {
      if (closed) throw new Error("Iroh transport is closed");
      const rawStream = await node.open_stream(
        String(target || ""),
        String(alpn || ""),
        handshake instanceof Uint8Array ? handshake : undefined
      );
      if (closed) {
        try {
          rawStream.abort();
        } catch {}
        throw new Error("Iroh transport closed during dial");
      }
      return {
        async write(data) {
          await rawStream.write(data instanceof Uint8Array ? data : new Uint8Array(data));
        },
        async finish() {
          await rawStream.finish();
        },
        async read(maxBytes) {
          const res = await rawStream.read(maxBytes);
          return res instanceof Uint8Array ? res : undefined;
        },
        abort() {
          try {
            rawStream.abort();
          } catch {}
        },
      };
    },
    async close() {
      if (closed) return;
      closed = true;
      if (onlineTimer) {
        clearTimeout(onlineTimer);
        onlineTimer = null;
      }
      emitStatus({
        state: "stopped",
        endpointId,
        relayURL: currentRelay,
        serviceCount,
        hasExitProxy,
      });
      const closing = Promise.resolve()
        .then(() => node.close())
        .catch(() => {});
      prevClosePromise = closing;
      await closing;
    },
  };
}
