// P2P Mutual and Enrollment PQC Handshake state machines
// (MLKEM1024-P384 hybrid KEM + FIPS 204 ML-DSA-87 + AES-256-GCM channel).
import { ml_dsa87, ml_kem1024_p384 } from "../../vendor/pqc_core.min.mjs";
import {
  ML_DSA_87_PUB_BYTES,
  ML_DSA_87_SIG_BYTES,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  CLUSTER_ID_RE,
  SHA512_HEX_RE,
  DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
  isPlainObject,
  isValidLabel,
  bytesToBase64Url,
  base64UrlToBytes,
  bytesToHex,
} from "./core/jcs_and_ids.js";
import { randomBytes } from "./core/backup_codec.js";
import {
  ML_DSA_87_SEC_BYTES,
  sha512Hex,
  deriveNodeId,
  verifyNodeCertificate,
  mlDsaVerifySafe,
} from "./crypto_identity.js";
import {
  PQC_PROTO_VERSION,
  HYBRID_KEM_PUB_BYTES,
  HYBRID_KEM_CT_BYTES,
  HYBRID_KEM_SS_BYTES,
  computeSasCode,
  PqcAeadChannel,
  resolveNow,
  normalizePskBytes,
  computePskCommitB64,
  computeTranscriptHashes,
  derivePqcSessionMaterial,
} from "./pqc_aead.js";

export {
  PQC_PROTO_VERSION,
  HYBRID_KEM_PUB_BYTES,
  HYBRID_KEM_CT_BYTES,
  HYBRID_KEM_SS_BYTES,
  computeSasCode,
  PqcAeadChannel,
};

export class PqcHandshakeInitiator {
  constructor({
    clusterId,
    nodeSecretKeyBytes,
    nodePubKeyBytes = null,
    cert = null,
    mode = "peer",
    pskBytes = null,
    enrollSecret = null,
    expectedRootPubHash = null,
    requestedRole = null,
    requestedVariant = null,
    requestedLabel = null,
    minEpoch = 0,
    revokedNodeIds = null,
    maxNotBeforeSkewMs = DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
    requireControlRoleForEnroll = true,
    now = null,
  } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid handshake clusterId");
    }
    if (mode !== "peer" && mode !== "enroll") {
      throw new Error("Invalid handshake mode");
    }
    if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
      throw new TypeError("Initiator nodeSecretKeyBytes must be a 4896-byte ML-DSA-87 Uint8Array");
    }

    this.clusterId = clusterId;
    this.mode = mode;
    this._nodeSecretKey = nodeSecretKeyBytes;
    this._minEpoch = minEpoch;
    this._revokedNodeIds = revokedNodeIds;
    this._expectedRootPubHash =
      expectedRootPubHash !== null && expectedRootPubHash !== undefined
        ? String(expectedRootPubHash).toLowerCase()
        : null;
    this._maxNotBeforeSkewMs = maxNotBeforeSkewMs;
    this._requireControlRoleForEnroll = requireControlRoleForEnroll !== false;
    this._now = now;
    this._state = "init";
    this._kemKp = null;
    this._nonceIBytes = null;
    this._helloMsg = null;

    if (mode === "peer") {
      if (!isPlainObject(cert) || !isPlainObject(cert.payload)) {
        throw new Error("Peer handshake initiator requires a signed node certificate");
      }
      if (cert.payload.clusterId !== clusterId) {
        throw new Error("Initiator certificate clusterId mismatch");
      }
      this._cert = cert;
      this._pskBytes = normalizePskBytes(pskBytes, enrollSecret);
      this._expectedRootPubHash =
        expectedRootPubHash !== null && expectedRootPubHash !== undefined
          ? String(expectedRootPubHash).toLowerCase()
          : null;
      this._enrollPayload = null;
    } else {
      if (!(nodePubKeyBytes instanceof Uint8Array) || nodePubKeyBytes.length !== ML_DSA_87_PUB_BYTES) {
        throw new TypeError("Enrollment initiator requires 2592-byte nodePubKeyBytes");
      }
      if (!VALID_NODE_ROLES.includes(requestedRole)) {
        throw new Error("Enrollment initiator requires a valid requestedRole");
      }
      if (!isValidLabel(requestedLabel)) {
        throw new Error("Enrollment initiator requires a valid requestedLabel");
      }
      if (requestedVariant !== null && requestedVariant !== undefined && !VALID_VARIANTS.includes(requestedVariant)) {
        throw new Error("Enrollment initiator received an invalid requestedVariant");
      }
      const psk = normalizePskBytes(pskBytes, enrollSecret);
      if (!psk) {
        throw new Error("Enrollment initiator requires pskBytes or enrollSecret");
      }
      if (typeof expectedRootPubHash !== "string" || !SHA512_HEX_RE.test(expectedRootPubHash.toLowerCase())) {
        throw new Error("Enrollment initiator requires a valid 128-hex expectedRootPubHash");
      }
      this._cert = null;
      this._pskBytes = psk;
      this._expectedRootPubHash = expectedRootPubHash.toLowerCase();
      this._enrollPayload = {
        nodePubKeyB64: bytesToBase64Url(nodePubKeyBytes),
        requestedRole,
        requestedLabel,
        ...(requestedVariant ? { requestedVariant } : {}),
      };
    }
  }

  createHello() {
    if (this._state !== "init") {
      throw new Error("Handshake hello already created");
    }
    this._kemKp = ml_kem1024_p384.keygen();
    this._nonceIBytes = randomBytes(32);
    const nonceI = bytesToBase64Url(this._nonceIBytes);
    const kemPkB64 = bytesToBase64Url(this._kemKp.publicKey);

    if (this.mode === "peer") {
      this._helloMsg = {
        t: "pqc_hello",
        proto: PQC_PROTO_VERSION,
        mode: "peer",
        clusterId: this.clusterId,
        nonceI,
        kemPkB64,
        certI: this._cert,
      };
    } else {
      this._helloMsg = {
        t: "pqc_hello",
        proto: PQC_PROTO_VERSION,
        mode: "enroll",
        clusterId: this.clusterId,
        nonceI,
        kemPkB64,
        ...this._enrollPayload,
      };
    }

    this._state = "hello_sent";
    return this._helloMsg;
  }

  start() {
    return this.createHello();
  }

  handleHelloAck(msg2) {
    if (this._state !== "hello_sent") {
      throw new Error("Handshake initiator is not awaiting pqc_hello_ack");
    }
    if (!isPlainObject(msg2) || msg2.t !== "pqc_hello_ack") {
      this._state = "failed";
      throw new Error("Expected pqc_hello_ack message");
    }
    if (typeof msg2.nonceR !== "string" || typeof msg2.kemCtB64 !== "string" || typeof msg2.sigR !== "string") {
      this._state = "failed";
      throw new Error("Malformed pqc_hello_ack fields");
    }

    let nonceRBytes;
    let kemCtBytes;
    let sigRBytes;
    try {
      nonceRBytes = base64UrlToBytes(msg2.nonceR);
      kemCtBytes = base64UrlToBytes(msg2.kemCtB64);
      sigRBytes = base64UrlToBytes(msg2.sigR);
    } catch {
      this._state = "failed";
      throw new Error("Invalid base64url field in pqc_hello_ack");
    }

    if (nonceRBytes.length !== 32) {
      this._state = "failed";
      throw new Error("Invalid responder nonce length");
    }
    if (kemCtBytes.length !== HYBRID_KEM_CT_BYTES) {
      this._state = "failed";
      throw new Error("Invalid MLKEM1024-P384 ciphertext length");
    }
    if (sigRBytes.length !== ML_DSA_87_SIG_BYTES) {
      this._state = "failed";
      throw new Error("Invalid responder ML-DSA-87 signature length");
    }

    const certRes = verifyNodeCertificate(msg2.certR, {
      expectedClusterId: this.clusterId,
      now: resolveNow(this._now),
      minEpoch: this._minEpoch,
      revokedNodeIds: this._revokedNodeIds,
      maxNotBeforeSkewMs: this._maxNotBeforeSkewMs,
      expectedRootPubHash: this._expectedRootPubHash,
    });
    if (!certRes.ok) {
      this._state = "failed";
      throw new Error(`Responder certificate rejected (${certRes.error})`);
    }
    if (this.mode === "enroll" && this._requireControlRoleForEnroll && certRes.payload.role !== "control") {
      this._state = "failed";
      throw new Error("Enrollment responder must hold a control role certificate");
    }

    const th1Input =
      this.mode === "peer"
        ? {
            proto: PQC_PROTO_VERSION,
            mode: "peer",
            clusterId: this.clusterId,
            nonceI: this._helloMsg.nonceI,
            nonceR: msg2.nonceR,
            kemPkB64: this._helloMsg.kemPkB64,
            kemCtB64: msg2.kemCtB64,
            certI: this._cert,
            certR: msg2.certR,
            ...(this._pskBytes
              ? { pskCommitB64: computePskCommitB64(this._pskBytes, this._nonceIBytes, nonceRBytes) }
              : {}),
          }
        : {
            proto: PQC_PROTO_VERSION,
            mode: "enroll",
            clusterId: this.clusterId,
            nonceI: this._helloMsg.nonceI,
            nonceR: msg2.nonceR,
            kemPkB64: this._helloMsg.kemPkB64,
            kemCtB64: msg2.kemCtB64,
            ...this._enrollPayload,
            certR: msg2.certR,
            pskCommitB64: computePskCommitB64(this._pskBytes, this._nonceIBytes, nonceRBytes),
          };

    const { th1, th2 } = computeTranscriptHashes(th1Input);

    if (!mlDsaVerifySafe(sigRBytes, th1, certRes.nodePubKey)) {
      this._state = "failed";
      throw new Error("Responder handshake signature verification failed");
    }

    let sharedSecret;
    try {
      sharedSecret = ml_kem1024_p384.decapsulate(kemCtBytes, this._kemKp.secretKey);
    } catch {
      this._state = "failed";
      throw new Error("MLKEM1024-P384 decapsulation failed");
    }

    const sigIBytes = ml_dsa87.sign(th2, this._nodeSecretKey);
    const { i2rKey, r2iKey, sasCode } = derivePqcSessionMaterial(
      sharedSecret,
      this._pskBytes,
      th2,
      this.clusterId
    );

    sharedSecret.fill(0);
    this._kemKp.secretKey.fill(0);
    if (this._pskBytes) this._pskBytes.fill(0);
    this._state = "established";

    const channel = new PqcAeadChannel({
      clusterId: this.clusterId,
      txKey: i2rKey,
      rxKey: r2iKey,
      txDir: "i2r",
      rxDir: "r2i",
    });

    return {
      message: {
        t: "pqc_finish",
        sigI: bytesToBase64Url(sigIBytes),
      },
      session: {
        clusterId: this.clusterId,
        mode: this.mode,
        role: "initiator",
        peerNodeId: certRes.payload.nodeId,
        peerNodePubKey: certRes.nodePubKey,
        peerCert: certRes.payload,
        peerRootPubHash: sha512Hex(certRes.rootPubKey),
        sasCode,
        transcriptHashHex: bytesToHex(th2),
        i2rKey,
        r2iKey,
        txKey: i2rKey,
        rxKey: r2iKey,
        channel,
      },
    };
  }
}

export class PqcHandshakeResponder {
  constructor({
    clusterId,
    nodeSecretKeyBytes,
    cert,
    mode = "peer",
    pskBytes = null,
    enrollSecret = null,
    minEpoch = 0,
    revokedNodeIds = null,
    expectedRootPubHash = null,
    maxNotBeforeSkewMs = DEFAULT_MAX_NOT_BEFORE_SKEW_MS,
    now = null,
  } = {}) {
    if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
      throw new Error("Invalid handshake clusterId");
    }
    if (mode !== "peer" && mode !== "enroll") {
      throw new Error("Invalid handshake mode");
    }
    if (!(nodeSecretKeyBytes instanceof Uint8Array) || nodeSecretKeyBytes.length !== ML_DSA_87_SEC_BYTES) {
      throw new TypeError("Responder nodeSecretKeyBytes must be a 4896-byte ML-DSA-87 Uint8Array");
    }
    if (!isPlainObject(cert) || !isPlainObject(cert.payload)) {
      throw new Error("Handshake responder requires a signed node certificate");
    }
    if (cert.payload.clusterId !== clusterId) {
      throw new Error("Responder certificate clusterId mismatch");
    }

    const psk = normalizePskBytes(pskBytes, enrollSecret);
    if (mode === "enroll" && !psk) {
      throw new Error("Enrollment responder requires pskBytes or enrollSecret");
    }

    this.clusterId = clusterId;
    this.mode = mode;
    this._nodeSecretKey = nodeSecretKeyBytes;
    this._cert = cert;
    this._pskBytes = psk;
    this._minEpoch = minEpoch;
    this._revokedNodeIds = revokedNodeIds;
    this._expectedRootPubHash =
      expectedRootPubHash !== null && expectedRootPubHash !== undefined
        ? String(expectedRootPubHash).toLowerCase()
        : null;
    this._maxNotBeforeSkewMs = maxNotBeforeSkewMs;
    this._now = now;
    this._state = "init";
    this._th2 = null;
    this._sharedSecret = null;
    this._peerNodePubKey = null;
    this._peerNodeId = null;
    this._peerCert = null;
    this._enrollRequest = null;
  }

  handleHello(msg1) {
    if (this._state !== "init") {
      throw new Error("Handshake responder already processed pqc_hello");
    }
    if (!isPlainObject(msg1) || msg1.t !== "pqc_hello") {
      this._state = "failed";
      throw new Error("Expected pqc_hello message");
    }
    if (msg1.proto !== PQC_PROTO_VERSION) {
      this._state = "failed";
      throw new Error("Unsupported or downgraded PQC protocol version");
    }
    const wireMode = msg1.mode === undefined ? "peer" : msg1.mode;
    if (wireMode !== this.mode) {
      this._state = "failed";
      throw new Error("Handshake mode mismatch");
    }
    if (msg1.clusterId !== this.clusterId) {
      this._state = "failed";
      throw new Error("Handshake clusterId mismatch");
    }
    if (typeof msg1.nonceI !== "string" || typeof msg1.kemPkB64 !== "string") {
      this._state = "failed";
      throw new Error("Malformed pqc_hello fields");
    }

    let nonceIBytes;
    let kemPkBytes;
    try {
      nonceIBytes = base64UrlToBytes(msg1.nonceI);
      kemPkBytes = base64UrlToBytes(msg1.kemPkB64);
    } catch {
      this._state = "failed";
      throw new Error("Invalid base64url field in pqc_hello");
    }
    if (nonceIBytes.length !== 32) {
      this._state = "failed";
      throw new Error("Invalid initiator nonce length");
    }
    if (kemPkBytes.length !== HYBRID_KEM_PUB_BYTES) {
      this._state = "failed";
      throw new Error("Invalid MLKEM1024-P384 public key length");
    }

    let enrollPayload = null;
    if (this.mode === "peer") {
      const certRes = verifyNodeCertificate(msg1.certI, {
        expectedClusterId: this.clusterId,
        expectedRootPubHash: this._expectedRootPubHash,
        now: resolveNow(this._now),
        minEpoch: this._minEpoch,
        revokedNodeIds: this._revokedNodeIds,
        maxNotBeforeSkewMs: this._maxNotBeforeSkewMs,
      });
      if (!certRes.ok) {
        this._state = "failed";
        throw new Error(`Initiator certificate rejected (${certRes.error})`);
      }
      this._peerNodePubKey = certRes.nodePubKey;
      this._peerNodeId = certRes.payload.nodeId;
      this._peerCert = certRes.payload;
    } else {
      if (typeof msg1.nodePubKeyB64 !== "string") {
        this._state = "failed";
        throw new Error("Enrollment pqc_hello requires nodePubKeyB64");
      }
      let candidatePub;
      try {
        candidatePub = base64UrlToBytes(msg1.nodePubKeyB64);
      } catch {
        this._state = "failed";
        throw new Error("Malformed enrollment nodePubKeyB64");
      }
      if (candidatePub.length !== ML_DSA_87_PUB_BYTES) {
        this._state = "failed";
        throw new Error("Invalid enrollment ML-DSA-87 public key length");
      }
      if (!VALID_NODE_ROLES.includes(msg1.requestedRole)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedRole");
      }
      if (!isValidLabel(msg1.requestedLabel)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedLabel");
      }
      if (msg1.requestedVariant !== undefined && !VALID_VARIANTS.includes(msg1.requestedVariant)) {
        this._state = "failed";
        throw new Error("Invalid enrollment requestedVariant");
      }
      enrollPayload = {
        nodePubKeyB64: msg1.nodePubKeyB64,
        requestedRole: msg1.requestedRole,
        requestedLabel: msg1.requestedLabel,
        ...(msg1.requestedVariant !== undefined ? { requestedVariant: msg1.requestedVariant } : {}),
      };
      this._peerNodePubKey = candidatePub;
      this._peerNodeId = deriveNodeId(candidatePub);
      this._peerCert = null;
      this._enrollRequest = {
        nodeId: this._peerNodeId,
        nodePubKeyB64: msg1.nodePubKeyB64,
        requestedRole: msg1.requestedRole,
        requestedVariant: msg1.requestedVariant || "primary",
        requestedLabel: msg1.requestedLabel,
      };
    }

    const nonceRBytes = randomBytes(32);
    const nonceR = bytesToBase64Url(nonceRBytes);

    let encap;
    try {
      encap = ml_kem1024_p384.encapsulate(kemPkBytes);
    } catch {
      this._state = "failed";
      throw new Error("MLKEM1024-P384 encapsulation failed");
    }

    const kemCtB64 = bytesToBase64Url(encap.cipherText);
    const th1Input =
      this.mode === "peer"
        ? {
            proto: PQC_PROTO_VERSION,
            mode: "peer",
            clusterId: this.clusterId,
            nonceI: msg1.nonceI,
            nonceR,
            kemPkB64: msg1.kemPkB64,
            kemCtB64,
            certI: msg1.certI,
            certR: this._cert,
            ...(this._pskBytes
              ? { pskCommitB64: computePskCommitB64(this._pskBytes, nonceIBytes, nonceRBytes) }
              : {}),
          }
        : {
            proto: PQC_PROTO_VERSION,
            mode: "enroll",
            clusterId: this.clusterId,
            nonceI: msg1.nonceI,
            nonceR,
            kemPkB64: msg1.kemPkB64,
            kemCtB64,
            ...enrollPayload,
            certR: this._cert,
            pskCommitB64: computePskCommitB64(this._pskBytes, nonceIBytes, nonceRBytes),
          };

    const { th1, th2 } = computeTranscriptHashes(th1Input);
    const sigRBytes = ml_dsa87.sign(th1, this._nodeSecretKey);

    this._th2 = th2;
    this._sharedSecret = encap.sharedSecret;
    this._state = "hello_acked";

    return {
      t: "pqc_hello_ack",
      nonceR,
      kemCtB64,
      certR: this._cert,
      sigR: bytesToBase64Url(sigRBytes),
    };
  }

  handleFinish(msg3) {
    if (this._state !== "hello_acked") {
      throw new Error("Handshake responder is not awaiting pqc_finish");
    }
    if (!isPlainObject(msg3) || msg3.t !== "pqc_finish" || typeof msg3.sigI !== "string") {
      this._state = "failed";
      throw new Error("Expected pqc_finish message");
    }

    let sigIBytes;
    try {
      sigIBytes = base64UrlToBytes(msg3.sigI);
    } catch {
      this._state = "failed";
      throw new Error("Invalid sigI encoding in pqc_finish");
    }

    if (!mlDsaVerifySafe(sigIBytes, this._th2, this._peerNodePubKey)) {
      this._state = "failed";
      throw new Error("Initiator handshake finish signature verification failed");
    }

    const { i2rKey, r2iKey, sasCode } = derivePqcSessionMaterial(
      this._sharedSecret,
      this._pskBytes,
      this._th2,
      this.clusterId
    );

    const transcriptHashHex = bytesToHex(this._th2);
    this._sharedSecret.fill(0);
    if (this._pskBytes) this._pskBytes.fill(0);
    this._state = "established";

    const channel = new PqcAeadChannel({
      clusterId: this.clusterId,
      txKey: r2iKey,
      rxKey: i2rKey,
      txDir: "r2i",
      rxDir: "i2r",
    });

    return {
      clusterId: this.clusterId,
      mode: this.mode,
      role: "responder",
      peerNodeId: this._peerNodeId,
      peerNodePubKey: this._peerNodePubKey,
      peerCert: this._peerCert,
      enrollRequest: this._enrollRequest,
      sasCode,
      transcriptHashHex,
      i2rKey,
      r2iKey,
      txKey: r2iKey,
      rxKey: i2rKey,
      channel,
    };
  }
}

export function createPqcHandshakePair(initiatorOpts, responderOpts) {
  return {
    initiator: new PqcHandshakeInitiator(initiatorOpts),
    responder: new PqcHandshakeResponder(responderOpts),
  };
}
