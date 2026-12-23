// ============================================================================
// phx.page Cluster Online PQC Enrollment (Joiner Side + DataChannel Framer)
// ============================================================================
// Executes the joiner side of the MLKEM1024-P384 + PSK + #rpk= pinned PQC
// enrollment handshake over WebRTC DataChannel, verifies the signed node
// certificate & cluster policies, sends encrypted delivery ack, and saves
// member credentials to the local vault.

import { base64UrlToBytes } from "./core/jcs_and_ids.js";
import { parseEnrollmentLocation } from "./core/urls.js";
import {
  sha512Hex,
  generateNodeIdentity,
  verifyNodeCertificate,
  verifyRoutingPolicy,
  verifyRevocationList,
  verifyViewerKeyPolicy,
  computeEnrollKnockToken,
} from "./crypto_identity.js";
import { PqcHandshakeInitiator } from "./pqc_handshake.js";
import {
  DEFAULT_ICE_SERVERS,
  mergeIceServers,
  encodeChunkedFrames,
  decodeFrame,
  ChunkReassembler,
  sendFramesWithBackpressure,
} from "../../p2p_protocol.js";
import { canRoleServeWeb, validateLabelOrFallback } from "./policy_controller.js";
import { buildWsUrl } from "./signal_transport.js";

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder("utf-8", { fatal: true });

export const ENROLL_FRAME_JSON = 0x20;
export const ENROLL_FRAME_AEAD = 0x21;
export const MAX_ENROLL_FRAME_BYTES = 256 * 1024;
export const DEFAULT_ENROLL_TTL_MS = 300_000;
export const DEFAULT_ENROLL_ACK_TIMEOUT_MS = 8_000;

export function attachEnrollmentFramer(dc, onMessage, onError) {
  const reassemblers = new Map();
  let nextStreamId = 1;

  const handleRaw = (raw) => {
    try {
      const frame = decodeFrame(raw);
      if (frame.type !== ENROLL_FRAME_JSON && frame.type !== ENROLL_FRAME_AEAD) {
        throw new Error(`Unexpected enrollment frame type (${frame.type})`);
      }
      let entry = reassemblers.get(frame.streamId);
      if (!entry) {
        entry = {
          type: frame.type,
          reasm: new ChunkReassembler(MAX_ENROLL_FRAME_BYTES),
        };
        reassemblers.set(frame.streamId, entry);
      } else if (entry.type !== frame.type) {
        reassemblers.delete(frame.streamId);
        throw new Error("Mismatched enrollment frame type on stream");
      }
      const full = entry.reasm.push(frame.payload, frame.fin);
      if (!full) return;
      reassemblers.delete(frame.streamId);
      if (entry.type === ENROLL_FRAME_JSON) {
        const obj = JSON.parse(utf8Dec.decode(full));
        onMessage({ kind: "json", data: obj });
      } else {
        onMessage({ kind: "aead", bytes: full });
      }
    } catch (err) {
      onError?.(err);
    }
  };

  dc.onmessage = (ev) => handleRaw(ev?.data ?? ev);

  return {
    async sendJson(obj) {
      const bytes = utf8Enc.encode(JSON.stringify(obj));
      const frames = encodeChunkedFrames(ENROLL_FRAME_JSON, nextStreamId++, bytes);
      await sendFramesWithBackpressure(dc, frames);
    },
    async sendAead(aeadBytes) {
      const frames = encodeChunkedFrames(ENROLL_FRAME_AEAD, nextStreamId++, aeadBytes);
      await sendFramesWithBackpressure(dc, frames);
    },
  };
}

export function waitForDcDrain(dc, timeoutMs) {
  if (!dc || dc.readyState !== "open" || (dc.bufferedAmount || 0) === 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearInterval(poll);
      clearTimeout(timer);
      resolve();
    };
    const poll = setInterval(() => {
      if (!dc || dc.readyState !== "open" || (dc.bufferedAmount || 0) === 0) finish();
    }, 25);
    poll.unref?.();
    const timer = setTimeout(finish, Math.max(50, timeoutMs));
    timer.unref?.();
  });
}

export function createEnrollmentJoiner({
  vault,
  WsCtor,
  PcCtor,
  resolvedSignalUrl,
  setActiveClusterId,
  refreshCacheFromStore,
  connectCluster,
  onEnrolledJoin = null,
  log,
}) {
  async function joinViaEnrollmentUrl(
    locationLike,
    {
      onSasReady = null,
      onStatus = null,
      autoConnect = true,
      timeoutMs = DEFAULT_ENROLL_TTL_MS,
    } = {}
  ) {
    const parsed = parseEnrollmentLocation(locationLike);
    if (!parsed) {
      throw new Error("URL does not contain an enrollment join link");
    }
    if (!parsed.ok) {
      throw new Error(parsed.error || "Invalid enrollment link");
    }

    const { enrollId, enrollSecret, clusterId, rootPubHash, role, variant, label } = parsed;
    const cleanLabel = validateLabelOrFallback(label, `${role}-${variant}`);
    const enrollKnockToken = computeEnrollKnockToken(enrollSecret);

    try {
      if (
        typeof window !== "undefined" &&
        locationLike === window.location &&
        window.history &&
        typeof window.history.replaceState === "function"
      ) {
        const cleanUrl = new URL(window.location.href);
        cleanUrl.searchParams.delete("join");
        cleanUrl.searchParams.delete("role");
        cleanUrl.searchParams.delete("variant");
        cleanUrl.searchParams.delete("label");
        cleanUrl.hash = "";
        window.history.replaceState(null, "", cleanUrl.pathname + cleanUrl.search);
      }
    } catch {}

    const emitJoinStatus = (stage, detail = "") => {
      try {
        onStatus?.({ stage, detail, clusterId, enrollId, role, variant, label: cleanLabel });
      } catch {}
    };

    emitJoinStatus("generating_keys", "Generating node key");
    const nodeIdentity = generateNodeIdentity(Date.now());
    const nodePubBytes = base64UrlToBytes(nodeIdentity.nodePubKeyB64);
    const nodeSecBytes = base64UrlToBytes(nodeIdentity.nodeSecretKeyB64);

    const wsUrl = buildWsUrl(resolvedSignalUrl(), {
      enroll: enrollId,
      role: "joiner",
      clusterId,
    });

    emitJoinStatus("connecting", "Connecting to enrollment signaling");

    const enrollResult = await new Promise((resolve, reject) => {
      let settled = false;
      let ws = null;
      let pc = null;
      let dc = null;
      let session = null;
      let remoteDescSet = false;
      const pendingCandidates = [];
      let overallTimer = null;

      const teardown = () => {
        if (overallTimer) {
          clearTimeout(overallTimer);
          overallTimer = null;
        }
        try { session?.channel?.destroy(); } catch {}
        try { dc?.close(); } catch {}
        try { pc?.close(); } catch {}
        try { ws?.close(1000, "Enrollment finished"); } catch {}
      };

      const fail = (err) => {
        if (settled) return;
        settled = true;
        teardown();
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const succeed = (val) => {
        if (settled) return;
        settled = true;
        teardown();
        resolve(val);
      };

      overallTimer = setTimeout(() => {
        fail(new Error("Enrollment timed out waiting for cluster approval"));
      }, timeoutMs);
      overallTimer.unref?.();

      const sendEnrollWs = (obj) => {
        if (!ws || ws.readyState !== 1) return false;
        try {
          ws.send(JSON.stringify(obj));
          return true;
        } catch {
          return false;
        }
      };

      const initiator = new PqcHandshakeInitiator({
        mode: "enroll",
        clusterId,
        nodeSecretKeyBytes: nodeSecBytes,
        nodePubKeyBytes: nodePubBytes,
        pskBytes: utf8Enc.encode(enrollSecret),
        expectedRootPubHash: rootPubHash,
        requestedRole: role,
        requestedVariant: variant,
        requestedLabel: cleanLabel,
      });

      const attachDataChannel = (channel) => {
        if (dc) return;
        dc = channel;
        dc.binaryType = "arraybuffer";

        const framer = attachEnrollmentFramer(
          dc,
          async (packet) => {
            try {
              if (packet.kind === "json") {
                const msg = packet.data;
                if (msg?.t === "pqc_hello_ack") {
                  const res = initiator.handleHelloAck(msg);
                  session = res.session;
                  await framer.sendJson(res.message);

                  emitJoinStatus("awaiting_approval", "Verify SAS code on an existing cluster tab");
                  try {
                    onSasReady?.(session.sasCode, {
                      sasCode: session.sasCode,
                      clusterId,
                      nodeId: nodeIdentity.nodeId,
                      role,
                      variant,
                      label: cleanLabel,
                    });
                  } catch {}

                  const encCsr = session.channel.encryptJson({
                    t: "enroll_csr",
                    nodePubKeyB64: nodeIdentity.nodePubKeyB64,
                    nodeId: nodeIdentity.nodeId,
                    requestedRole: role,
                    requestedVariant: variant,
                    requestedLabel: cleanLabel,
                  });
                  await framer.sendAead(encCsr);
                }
                return;
              }

              if (packet.kind === "aead") {
                if (!session?.channel) {
                  throw new Error("Received encrypted payload before handshake established");
                }
                const reply = session.channel.decryptJson(packet.bytes);
                if (reply?.t === "enroll_rejected") {
                  fail(new Error(reply.reason || "Enrollment rejected by cluster controller"));
                  return;
                }
                if (reply?.t === "enroll_cert") {
                  const certCheck = verifyNodeCertificate(reply.cert, {
                    expectedClusterId: clusterId,
                    expectedRootPubHash: rootPubHash,
                    now: Date.now(),
                  });
                  if (!certCheck.ok) {
                    throw new Error(`Signed certificate rejected (${certCheck.error})`);
                  }
                  if (
                    certCheck.payload.nodeId !== nodeIdentity.nodeId ||
                    certCheck.payload.nodePubKeyB64 !== nodeIdentity.nodePubKeyB64
                  ) {
                    throw new Error("Signed certificate does not match local node identity");
                  }
                  const certNeedsViewerKey = canRoleServeWeb(certCheck.payload.role);
                  if (certNeedsViewerKey) {
                    if (typeof reply.viewerKey !== "string" || reply.viewerKey.length < 16) {
                      throw new Error("Cluster enrollment response missing valid viewerKey");
                    }
                  }
                  if (reply.routingPolicy) {
                    const polCheck = verifyRoutingPolicy(reply.routingPolicy, {
                      expectedClusterId: clusterId,
                    });
                    if (!polCheck.ok) {
                      throw new Error(`Cluster routing policy rejected (${polCheck.error})`);
                    }
                  }
                  if (reply.revocationList) {
                    const revCheck = verifyRevocationList(reply.revocationList, {
                      expectedClusterId: clusterId,
                    });
                    if (!revCheck.ok) {
                      throw new Error(`Cluster revocation list rejected (${revCheck.error})`);
                    }
                  }
                  if (reply.viewerKeyPolicy) {
                    const vkCheck = verifyViewerKeyPolicy(reply.viewerKeyPolicy, {
                      expectedClusterId: clusterId,
                    });
                    if (!vkCheck.ok) {
                      throw new Error(`Cluster viewer key policy rejected (${vkCheck.error})`);
                    }
                  }

                  let peerRootKeypair = null;
                  if (certCheck.payload.role === "control") {
                    const rk = reply.rootKeypair;
                    if (
                      !rk ||
                      typeof rk !== "object" ||
                      typeof rk.rootPubKeyB64 !== "string" ||
                      typeof rk.rootSecretKeyB64 !== "string" ||
                      rk.rootSecretKeyB64.length < 32 ||
                      rk.rootPubKeyB64 !== certCheck.payload.rootPubKeyB64 ||
                      sha512Hex(base64UrlToBytes(rk.rootPubKeyB64)) !== rootPubHash
                    ) {
                      throw new Error("Cluster enrollment response missing valid peer cluster key");
                    }
                    peerRootKeypair = {
                      rootPubKeyB64: rk.rootPubKeyB64,
                      rootSecretKeyB64: rk.rootSecretKeyB64,
                      rootPubHash,
                    };
                  }

                  // Acknowledge delivery over encrypted PqcAeadChannel before tearing down.
                  // Detach error/close handlers first so remote pc.close() after receiving enroll_ack
                  // cannot trigger Chrome's SCTP User-Initiated Abort RTCErrorEvent mid-drain.
                  dc.onerror = null;
                  dc.onclose = null;
                  try {
                    const encAck = session.channel.encryptJson({ t: "enroll_ack", ok: true });
                    await framer.sendAead(encAck);
                    await waitForDcDrain(dc, 500);
                  } catch {}

                  succeed({
                    cert: reply.cert,
                    rootKeypair: peerRootKeypair,
                    ephemeral: Boolean(reply.ephemeral),
                    viewerKey: certNeedsViewerKey ? reply.viewerKey : null,
                    viewerKeyPolicy: certNeedsViewerKey ? (reply.viewerKeyPolicy || null) : null,
                    routingPolicy: reply.routingPolicy || null,
                    revocationList: reply.revocationList || null,
                    clusterName: reply.clusterName || `Cluster ${clusterId.slice(0, 8)}`,
                    sasCode: session.sasCode,
                  });
                }
              }
            } catch (err) {
              fail(err);
            }
          },
          (err) => fail(err)
        );

        const sendHello = () => {
          emitJoinStatus("handshaking", "Securing connection");
          const hello = initiator.createHello();
          framer.sendJson(hello).catch(fail);
        };

        if (dc.readyState === "open") sendHello();
        else dc.onopen = sendHello;
        dc.onclose = () => {
          if (!settled) fail(new Error("Enrollment channel closed before certificate received"));
        };
        dc.onerror = () => {
          if (!settled) fail(new Error("Enrollment DataChannel error"));
        };
      };

      ws = new WsCtor(wsUrl);
      ws.onopen = () => {
        sendEnrollWs({
          type: "enroll-join",
          enrollKnockToken,
          clusterId,
        });
      };

      ws.onmessage = async (ev) => {
        let msg;
        try {
          msg = JSON.parse(String(ev.data));
        } catch {
          return;
        }
        if (!msg || typeof msg !== "object") return;

        if (msg.type === "enroll-joined") {
          emitJoinStatus("webrtc", "Negotiating direct peer connection");
          const iceServers = mergeIceServers(msg.iceServers, DEFAULT_ICE_SERVERS);
          pc = new PcCtor({ iceServers });
          pc.onicecandidate = (e) => {
            if (!e || !e.candidate) return;
            const cand = typeof e.candidate.toJSON === "function" ? e.candidate.toJSON() : e.candidate;
            sendEnrollWs({ type: "signal", payload: { type: "candidate", candidate: cand } });
          };
          pc.ondatachannel = (e) => {
            const ch = e?.channel;
            if (ch && ch.label === "enroll") {
              attachDataChannel(ch);
            }
          };
          return;
        }

        if (msg.type === "signal" && msg.payload && pc) {
          try {
            const p = msg.payload;
            if (p.type === "offer" && typeof p.sdp === "string") {
              await pc.setRemoteDescription({ type: "offer", sdp: p.sdp });
              remoteDescSet = true;
              const queued = pendingCandidates.splice(0);
              for (const cand of queued) {
                await pc.addIceCandidate(cand).catch(() => {});
              }
              const answer = await pc.createAnswer();
              await pc.setLocalDescription(answer);
              sendEnrollWs({
                type: "signal",
                payload: { type: "answer", sdp: pc.localDescription?.sdp || answer.sdp },
              });
            } else if (p.type === "candidate" && p.candidate) {
              if (!remoteDescSet) {
                if (pendingCandidates.length < 128) pendingCandidates.push(p.candidate);
              } else {
                await pc.addIceCandidate(p.candidate).catch(() => {});
              }
            }
          } catch (err) {
            fail(err);
          }
          return;
        }

        if (msg.type === "error") {
          if (!settled && !session) {
            fail(new Error(String(msg.message || msg.code || "Enrollment rejected by signaling")));
          }
        }
      };

      // Guard ws.onerror once PQC session is up so signaling blips never kill enrollment
      ws.onerror = () => {
        if (settled || session) return;
        fail(new Error("Failed to connect to enrollment signaling"));
      };
      ws.onclose = () => {
        if (!settled && !session) {
          fail(new Error("Enrollment invite closed or expired before handshake completed"));
        }
      };
    });

    const now = Date.now();
    const isFullPeer = Boolean(
      enrollResult.cert?.payload?.role === "control" && enrollResult.rootKeypair
    );
    const record = {
      clusterId,
      name: validateLabelOrFallback(enrollResult.clusterName, `Cluster ${clusterId.slice(0, 8)}`),
      isController: isFullPeer,
      rootKeypair: isFullPeer ? enrollResult.rootKeypair : null,
      rootPubHash: enrollResult.cert?.payload?.rootPubKeyB64
        ? sha512Hex(base64UrlToBytes(enrollResult.cert.payload.rootPubKeyB64))
        : "",
      viewerKey: enrollResult.viewerKey,
      viewerKeyEpoch:
        enrollResult.viewerKeyPolicy?.payload?.keyEpoch || (enrollResult.viewerKey ? 1 : 0),
      viewerKeyPolicy: enrollResult.viewerKeyPolicy,
      nodeIdentity: {
        nodeId: nodeIdentity.nodeId,
        nodePubKeyB64: nodeIdentity.nodePubKeyB64,
        nodeSecretKeyB64: nodeIdentity.nodeSecretKeyB64,
      },
      nodeCert: enrollResult.cert,
      routingPolicy: enrollResult.routingPolicy,
      revocationList: enrollResult.revocationList,
      knownNodes: {
        [nodeIdentity.nodeId]: {
          nodeId: nodeIdentity.nodeId,
          label: enrollResult.cert.payload.label,
          role: enrollResult.cert.payload.role,
          variant: enrollResult.cert.payload.variant,
          expiresAt: enrollResult.cert.payload.expiresAt,
        },
      },
      createdAt: now,
      updatedAt: now,
    };

    const isEphem = Boolean(enrollResult.ephemeral);
    await vault.saveCluster(record, { ephemeral: isEphem });
    if (!isEphem) await vault.setActiveClusterId(clusterId);
    setActiveClusterId(clusterId);
    try { onEnrolledJoin?.(nodeIdentity.nodeId, enrollResult.cert.payload.role); } catch {}
    await refreshCacheFromStore();
    emitJoinStatus("approved", "Certificate verified and saved to vault");
    log(
      `[cluster] Joined cluster ${clusterId} as ${enrollResult.cert.payload.label} (${enrollResult.cert.payload.role})`
    );

    if (autoConnect) {
      const shouldServeWeb = canRoleServeWeb(enrollResult.cert.payload.role);
      emitJoinStatus("connecting_cluster", "Connecting to live cluster");
      await connectCluster(clusterId, { serveWeb: shouldServeWeb });
    }

    emitJoinStatus("connected", "Connected to cluster");
    return {
      clusterId,
      nodeId: nodeIdentity.nodeId,
      cert: enrollResult.cert,
      sasCode: enrollResult.sasCode,
    };
  }

  return {
    joinViaEnrollmentUrl,
  };
}
