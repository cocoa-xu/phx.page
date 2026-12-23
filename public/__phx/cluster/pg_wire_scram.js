// ============================================================================
// PostgreSQL v3.0 Wire Startup Parser & Web Crypto SCRAM-SHA-256 Terminator
// ============================================================================
// Pure browser/Node Web Crypto helpers for serving-side PG17 auth termination
// (db_router.js) and External BYODB gateways (external_pg_bridge.js).
// Zero Node-only imports; pins auth methods strictly (default SCRAM-SHA-256).

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export const PG_PROTO_V3 = 196608; // 0x00030000
export const PG_SSL_REQUEST = 80877103;
export const PG_GSS_REQUEST = 80877104;
export const PG_CANCEL_REQUEST = 80877102;
const MAX_STARTUP_BYTES = 16 * 1024;
const MAX_AUTH_MSG_BYTES = 32 * 1024;

const SAFE_FORWARD_PARAMS = new Set([
  "client_encoding",
  "application_name",
  "DateStyle",
  "datestyle",
  "TimeZone",
  "timezone",
  "extra_float_digits",
  "search_path",
  "options",
]);

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i += 1) out[i] = a[i] ^ b[i];
  return out;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function concatBytes(parts) {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

async function hmacSha256(keyBytes, msgBytes) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, msgBytes));
}

async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

async function pbkdf2Sha256(password, saltBytes, iterations) {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    utf8Enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    baseKey,
    256
  );
  return new Uint8Array(bits);
}

export function generateRandomSecretHex(bytesLen = 24) {
  const buf = new Uint8Array(bytesLen);
  globalThis.crypto.getRandomValues(buf);
  let out = "";
  for (let i = 0; i < buf.length; i += 1) out += buf[i].toString(16).padStart(2, "0");
  return out;
}

export async function generateScramVerifier(password, { iterations = 4096 } = {}) {
  if (typeof password !== "string" || password.length < 8) {
    throw new Error("SCRAM password must be at least 8 characters");
  }
  const salt = new Uint8Array(16);
  globalThis.crypto.getRandomValues(salt);
  const salted = await pbkdf2Sha256(password, salt, iterations);
  const clientKey = await hmacSha256(salted, utf8Enc.encode("Client Key"));
  const storedKey = await sha256(clientKey);
  const serverKey = await hmacSha256(salted, utf8Enc.encode("Server Key"));
  salted.fill(0);
  clientKey.fill(0);
  return `SCRAM-SHA-256$${iterations}:${bytesToBase64(salt)}$${bytesToBase64(storedKey)}:${bytesToBase64(serverKey)}`;
}

export function buildStartupPacket(params) {
  const parts = [];
  for (const [k, v] of Object.entries(params || {})) {
    if (typeof k !== "string" || !k || v === undefined || v === null) continue;
    parts.push(utf8Enc.encode(k), new Uint8Array([0]), utf8Enc.encode(String(v)), new Uint8Array([0]));
  }
  parts.push(new Uint8Array([0]));
  const body = concatBytes(parts);
  const totalLen = 8 + body.byteLength;
  const out = new Uint8Array(totalLen);
  const dv = new DataView(out.buffer);
  dv.setInt32(0, totalLen, false);
  dv.setInt32(4, PG_PROTO_V3, false);
  out.set(body, 8);
  return out;
}

export function rewriteAppStartupParams(originalParams, { user, database }) {
  const out = { user, database };
  for (const [k, v] of Object.entries(originalParams || {})) {
    if (SAFE_FORWARD_PARAMS.has(k) && typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

export function buildPgErrorPacket(sqlState = "57P03", message = "Database unavailable") {
  const fields = concatBytes([
    utf8Enc.encode("SFATAL\0"),
    utf8Enc.encode("VFATAL\0"),
    utf8Enc.encode(`C${sqlState}\0`),
    utf8Enc.encode(`M${message}\0`),
    new Uint8Array([0]),
  ]);
  const out = new Uint8Array(1 + 4 + fields.byteLength);
  out[0] = 0x45; // 'E'
  new DataView(out.buffer).setInt32(1, 4 + fields.byteLength, false);
  out.set(fields, 5);
  return out;
}

export function buildPgFrontendMessage(typeByte, payloadBytes) {
  const out = new Uint8Array(1 + 4 + payloadBytes.byteLength);
  out[0] = typeByte & 0xff;
  new DataView(out.buffer).setInt32(1, 4 + payloadBytes.byteLength, false);
  out.set(payloadBytes, 5);
  return out;
}

export function createBufferedByteReader(reader) {
  let buf = new Uint8Array(0);
  let eof = false;

  async function ensure(minBytes) {
    while (buf.byteLength < minBytes) {
      if (eof) return false;
      const { value, done } = await reader.read();
      if (done) {
        eof = true;
        return buf.byteLength >= minBytes;
      }
      if (!value || value.byteLength === 0) continue;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      const next = new Uint8Array(buf.byteLength + chunk.byteLength);
      next.set(buf, 0);
      next.set(chunk, buf.byteLength);
      buf = next;
    }
    return true;
  }

  async function readExact(n) {
    const ok = await ensure(n);
    if (!ok) return null;
    const slice = buf.slice(0, n);
    buf = buf.slice(n);
    return slice;
  }

  function takeRemainder() {
    const rem = buf;
    buf = new Uint8Array(0);
    return rem;
  }

  return { readExact, takeRemainder };
}

export async function readPgClientStartup(bufReader, clientWriter) {
  for (let attempts = 0; attempts < 4; attempts += 1) {
    const hdr = await bufReader.readExact(8);
    if (!hdr) return { kind: "eof" };
    const dv = new DataView(hdr.buffer, hdr.byteOffset, 8);
    const len = dv.getInt32(0, false);
    const code = dv.getInt32(4, false);
    if (len < 8 || len > MAX_STARTUP_BYTES) {
      return { kind: "error", message: "Invalid PostgreSQL startup packet length" };
    }
    if (code === PG_SSL_REQUEST && len === 8) {
      await clientWriter.write(new Uint8Array([0x4e])); // 'N'
      continue;
    }
    if (code === PG_GSS_REQUEST && len === 8) {
      await clientWriter.write(new Uint8Array([0x4e])); // 'N'
      continue;
    }
    const bodyLen = len - 8;
    const body = bodyLen > 0 ? await bufReader.readExact(bodyLen) : new Uint8Array(0);
    if (!body) return { kind: "eof" };
    const rawBytes = concatBytes([hdr, body]);
    if (code === PG_CANCEL_REQUEST && len === 16) {
      const bdv = new DataView(body.buffer, body.byteOffset, 8);
      return { kind: "cancel", pid: bdv.getInt32(0, false), secret: bdv.getInt32(4, false), rawBytes };
    }
    if (code !== PG_PROTO_V3) {
      return { kind: "error", message: `Unsupported PostgreSQL protocol code ${code}` };
    }
    const params = {};
    let idx = 0;
    while (idx < body.byteLength && body[idx] !== 0) {
      const kEnd = body.indexOf(0, idx);
      if (kEnd === -1) break;
      const key = utf8Dec.decode(body.subarray(idx, kEnd));
      idx = kEnd + 1;
      const vEnd = body.indexOf(0, idx);
      if (vEnd === -1) break;
      const val = utf8Dec.decode(body.subarray(idx, vEnd));
      idx = vEnd + 1;
      if (key) params[key] = val;
    }
    return { kind: "startup", params, rawBytes };
  }
  return { kind: "error", message: "Too many PostgreSQL startup negotiation packets" };
}

function parseScramAttrs(str) {
  const out = {};
  for (const part of str.split(",")) {
    const eq = part.indexOf("=");
    if (eq > 0) out[part.slice(0, eq)] = part.slice(eq + 1);
  }
  return out;
}

export async function terminatePgBackendAuth({
  upstreamBufReader,
  upstreamWriter,
  clientWriter,
  password,
  allowedAuth = ["scram-sha-256"],
}) {
  const allowSet = new Set(Array.isArray(allowedAuth) ? allowedAuth : ["scram-sha-256"]);
  let scramState = null;

  while (true) {
    const hdr = await upstreamBufReader.readExact(5);
    if (!hdr) return { ok: false, error: "Upstream PostgreSQL closed during auth" };
    const msgType = hdr[0];
    const msgLen = new DataView(hdr.buffer, hdr.byteOffset, 5).getInt32(1, false);
    if (msgLen < 4 || msgLen > MAX_AUTH_MSG_BYTES) {
      return { ok: false, error: "Malformed PostgreSQL backend auth message" };
    }
    const body = msgLen > 4 ? await upstreamBufReader.readExact(msgLen - 4) : new Uint8Array(0);
    if (!body) return { ok: false, error: "Truncated PostgreSQL backend auth message" };

    if (msgType === 0x45) {
      // Forward backend ErrorResponse ('E') directly to client
      await clientWriter.write(concatBytes([hdr, body]));
      return { ok: false, error: "Upstream PostgreSQL returned ErrorResponse" };
    }
    if (msgType !== 0x52) {
      // Non-auth message before AuthenticationOk is unexpected; pass through if already ok
      return { ok: false, error: `Unexpected PG backend frame 0x${msgType.toString(16)} before auth ok` };
    }
    if (body.byteLength < 4) return { ok: false, error: "Truncated Authentication message" };
    const authCode = new DataView(body.buffer, body.byteOffset, 4).getInt32(0, false);

    if (authCode === 0) {
      // AuthenticationOk
      if (scramState && !scramState.serverVerified) {
        return { ok: false, error: "PostgreSQL skipped SCRAM-SHA-256 server signature verification" };
      }
      await clientWriter.write(concatBytes([hdr, body]));
      return { ok: true };
    }

    if (authCode === 3) {
      // AuthenticationCleartextPassword
      if (!allowSet.has("cleartext")) {
        return { ok: false, error: "Refused unpinned cleartext password downgrade" };
      }
      const pwBytes = concatBytes([utf8Enc.encode(password), new Uint8Array([0])]);
      await upstreamWriter.write(buildPgFrontendMessage(0x70, pwBytes));
      continue;
    }

    if (authCode === 10) {
      // AuthenticationSASL: null-separated list of mechanisms
      if (!allowSet.has("scram-sha-256")) {
        return { ok: false, error: "Server offered SASL but scram-sha-256 is not allowed" };
      }
      const mechs = utf8Dec.decode(body.subarray(4)).split("\0").filter(Boolean);
      if (!mechs.includes("SCRAM-SHA-256")) {
        return { ok: false, error: `Server SASL mechanisms (${mechs.join(",")}) lack SCRAM-SHA-256` };
      }
      const nonceBytes = new Uint8Array(18);
      globalThis.crypto.getRandomValues(nonceBytes);
      const clientNonce = bytesToBase64(nonceBytes);
      const clientFirstBare = `n=,r=${clientNonce}`;
      const clientFirst = `n,,${clientFirstBare}`;
      scramState = { clientNonce, clientFirstBare, expectedServerSig: null, serverVerified: false };

      const mechBytes = concatBytes([utf8Enc.encode("SCRAM-SHA-256"), new Uint8Array([0])]);
      const initBytes = utf8Enc.encode(clientFirst);
      const lenBuf = new Uint8Array(4);
      new DataView(lenBuf.buffer).setInt32(0, initBytes.byteLength, false);
      await upstreamWriter.write(buildPgFrontendMessage(0x70, concatBytes([mechBytes, lenBuf, initBytes])));
      continue;
    }

    if (authCode === 11) {
      // AuthenticationSASLContinue
      if (!scramState) return { ok: false, error: "Unexpected SASLContinue" };
      const serverFirst = utf8Dec.decode(body.subarray(4));
      const attrs = parseScramAttrs(serverFirst);
      const serverNonce = attrs.r || "";
      const saltB64 = attrs.s || "";
      const iter = Number.parseInt(attrs.i || "0", 10);
      if (!serverNonce.startsWith(scramState.clientNonce) || serverNonce.length <= scramState.clientNonce.length) {
        return { ok: false, error: "Invalid SCRAM server nonce" };
      }
      if (!saltB64 || !Number.isInteger(iter) || iter < 4096 || iter > 1_000_000) {
        return { ok: false, error: "Invalid SCRAM salt or iteration count" };
      }
      const saltBytes = base64ToBytes(saltB64);
      const salted = await pbkdf2Sha256(password, saltBytes, iter);
      const clientKey = await hmacSha256(salted, utf8Enc.encode("Client Key"));
      const storedKey = await sha256(clientKey);
      const serverKey = await hmacSha256(salted, utf8Enc.encode("Server Key"));

      const clientFinalWithoutProof = `c=biws,r=${serverNonce}`;
      const authMessage = utf8Enc.encode(
        `${scramState.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`
      );
      const clientSig = await hmacSha256(storedKey, authMessage);
      const clientProof = xorBytes(clientKey, clientSig);
      scramState.expectedServerSig = await hmacSha256(serverKey, authMessage);
      salted.fill(0);
      clientKey.fill(0);
      serverKey.fill(0);

      const clientFinal = `${clientFinalWithoutProof},p=${bytesToBase64(clientProof)}`;
      await upstreamWriter.write(buildPgFrontendMessage(0x70, utf8Enc.encode(clientFinal)));
      continue;
    }

    if (authCode === 12) {
      // AuthenticationSASLFinal
      if (!scramState || !scramState.expectedServerSig) {
        return { ok: false, error: "Unexpected SASLFinal" };
      }
      const serverFinal = utf8Dec.decode(body.subarray(4));
      const attrs = parseScramAttrs(serverFinal);
      if (!attrs.v) return { ok: false, error: "Missing SCRAM server verifier" };
      const gotSig = base64ToBytes(attrs.v);
      if (!constantTimeEqual(gotSig, scramState.expectedServerSig)) {
        return { ok: false, error: "SCRAM-SHA-256 server signature verification failed" };
      }
      scramState.serverVerified = true;
      continue;
    }

    return { ok: false, error: `Refused unpinned PostgreSQL auth code ${authCode}` };
  }
}
