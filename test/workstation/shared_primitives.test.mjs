import test from "node:test";
import assert from "node:assert/strict";
import {
  isPlainObject,
  toUint8Array,
  concatBytes,
  concatUint8Arrays,
  indexOfBytes,
  bytesToHex,
  hexToBytes,
  hexToBytesOrNull,
  bytesToBase64Url,
  base64UrlToBytes,
  base32LowerEncode,
  constantTimeEqualBytes,
  constantTimeEqualStrings,
} from "../../public/__phx/shared/bytes.js";
import { decodePathConvergent, stripQueryAndHash } from "../../public/__phx/shared/path_decode.js";
import {
  CRLF2,
  latin1Enc,
  latin1Dec,
  encodeChunk,
  sanitizeHeaderValue,
  StreamBuffer,
} from "../../public/__phx/shared/http1_wire.js";
import { encodeClientWsFrame, readServerWsFrame } from "../../public/__phx/shared/ws_wire.js";
import { buildSignalWsUrl } from "../../public/__phx/shared/signal_url.js";

function readerFromChunks(chunks) {
  let i = 0;
  return {
    async read() {
      if (i >= chunks.length) return { value: undefined, done: true };
      return { value: chunks[i++], done: false };
    },
  };
}

test("bytes.js round-trips hex, base64url, base32, concat, and constant-time equality", () => {
  assert.equal(isPlainObject({ a: 1 }), true);
  assert.equal(isPlainObject(Object.create(null)), true);
  assert.equal(isPlainObject([]), false);
  assert.equal(isPlainObject(null), false);

  const raw = new Uint8Array([0, 1, 2, 254, 255]);
  assert.deepEqual(hexToBytes(bytesToHex(raw)), raw);
  assert.equal(hexToBytesOrNull("zz"), null);
  assert.throws(() => hexToBytes("zz"));

  const b64 = bytesToBase64Url(raw);
  assert.deepEqual(base64UrlToBytes(b64), raw);
  assert.deepEqual(base64UrlToBytes("", { allowEmpty: true }), new Uint8Array(0));
  assert.throws(() => base64UrlToBytes("", { allowEmpty: false }));
  // Non-canonical trailing bits rejected in strict mode, allowed in loose mode
  assert.throws(() => base64UrlToBytes("AB", { strictCanonical: true }));
  assert.deepEqual(base64UrlToBytes("AB", { strictCanonical: false }), new Uint8Array([0]));

  assert.equal(base32LowerEncode(new TextEncoder().encode("foobar")), "mzxw6ytboi");
  assert.deepEqual(concatBytes(new Uint8Array([1, 2]), new Uint8Array([3])), new Uint8Array([1, 2, 3]));
  assert.deepEqual(concatUint8Arrays([new Uint8Array([1]), new Uint8Array([2, 3])]), new Uint8Array([1, 2, 3]));
  assert.equal(indexOfBytes(new Uint8Array([10, 20, 30, 40]), new Uint8Array([20, 30])), 1);

  assert.equal(constantTimeEqualBytes(raw, new Uint8Array([0, 1, 2, 254, 255])), true);
  assert.equal(constantTimeEqualBytes(raw, new Uint8Array([0, 1, 2, 254, 0])), false);
  assert.equal(constantTimeEqualStrings("abc", "abc"), true);
  assert.equal(constantTimeEqualStrings("abc", "abd"), false);
  assert.deepEqual(toUint8Array(raw.buffer), raw);
});

test("path_decode.js preserves per-call-site malformed and non-converged semantics", () => {
  const hitSw = (s) => s === "/sw.js";
  const cases = [
    // Normal hit on pass 0, 1, 2
    { name: "direct hit", input: "/sw.js", opts: {}, expected: true },
    { name: "double-encoded hit", input: "/%2573w.js", opts: {}, expected: true },
    { name: "benign path", input: "/tasks/1", opts: {}, expected: false },
    // Malformed percent-encoding: fail-closed (true) vs fail-open (false) vs throw
    { name: "malformed fail-closed", input: "/%E0%A4%A", opts: { onMalformed: true }, expected: true },
    { name: "malformed fail-open (sw isStaticShellPath default)", input: "/%E0%A4%A", opts: { onMalformed: false }, expected: false },
    // 5-times encoded (does not converge in 4 passes): fail-closed vs fail-open vs no extra probe
    { name: "5x encoded fail-closed", input: "/%252525252561", opts: { onUnconverged: true }, expected: true },
    { name: "5x encoded fail-open", input: "/%252525252561", opts: { onUnconverged: false }, expected: false },
    {
      name: "4x encoded converges on extra probe",
      input: "/%25252561",
      opts: { onUnconverged: true, extraConvergenceProbe: true },
      expected: false,
    },
    {
      name: "4x encoded fails when extraConvergenceProbe=false (llm_bridge 4-pass strict)",
      input: "/%25252561",
      opts: { onUnconverged: true, extraConvergenceProbe: false },
      expected: true,
    },
  ];
  for (const tc of cases) {
    assert.equal(decodePathConvergent(tc.input, hitSw, tc.opts), tc.expected, tc.name);
  }
  assert.throws(
    () =>
      decodePathConvergent("/%ZZ", () => false, {
        onMalformed: () => {
          throw new Error("bad pct");
        },
      }),
    /bad pct/
  );
  assert.equal(stripQueryAndHash("/a/b?x=1#y"), "/a/b");
});

test("http1_wire.js StreamBuffer, strict latin1Enc, encodeChunk, and ws_wire.js round-trip", async () => {
  assert.equal(latin1Dec(latin1Enc("GET / HTTP/1.1\r\n")), "GET / HTTP/1.1\r\n");
  assert.throws(() => latin1Enc("bad\u2603"));
  assert.equal(sanitizeHeaderValue("a\r\nb\0c"), "a b c");
  assert.equal(latin1Dec(encodeChunk(latin1Enc("hello"))), "5\r\nhello\r\n");

  // 1-byte trickle StreamBuffer readUntil + readExact + readRest
  const payload = latin1Enc("HTTP/1.1 200 OK\r\n\r\nbody1234");
  const trickle = Array.from(payload, (b) => new Uint8Array([b]));
  const sb = new StreamBuffer(readerFromChunks(trickle));
  const head = await sb.readUntil(CRLF2, 1024);
  assert.equal(latin1Dec(head), "HTTP/1.1 200 OK");
  assert.equal(latin1Dec(await sb.readExact(4)), "body");
  assert.equal(latin1Dec(await sb.readRest(1024)), "1234");

  // HEADER_TOO_LARGE and IDLE_TIMEOUT codes
  const bigSb = new StreamBuffer(readerFromChunks([latin1Enc("A".repeat(100))]));
  await assert.rejects(() => bigSb.readUntil(CRLF2, 16), (err) => err.code === "HEADER_TOO_LARGE");

  const hungSb = new StreamBuffer({ read: () => new Promise(() => {}) });
  await assert.rejects(() => hungSb.readUntil(CRLF2, 1024, 20), (err) => err.code === "IDLE_TIMEOUT");

  // WS wire frame encode/decode (small + medium 126-byte)
  const msg = new Uint8Array(200).fill(0x42);
  const frame = encodeClientWsFrame(0x2, msg);
  const wsSb = new StreamBuffer(readerFromChunks([frame.subarray(0, 5), frame.subarray(5)]));
  const decoded = await readServerWsFrame(wsSb, 4096);
  assert.equal(decoded.fin, true);
  assert.equal(decoded.opcode, 0x2);
  assert.deepEqual(decoded.payload, msg);

  assert.equal(
    buildSignalWsUrl("https://signal.phx.page/__signal", { room: "abc", role: "host" }),
    "wss://signal.phx.page/__signal?room=abc&role=host"
  );
});
