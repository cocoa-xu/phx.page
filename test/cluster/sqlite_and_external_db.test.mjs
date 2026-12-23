import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import * as cryptoCore from "../../public/cluster_crypto.js";
import {
  buildGuestSqliteFenceElixir,
  buildSqliteFenceUpdateCmd,
  buildSqlitePromoteStandbyCmd,
  buildSqliteVacuumSnapshotCmd,
  createSqliteHaController,
} from "../../public/__phx/cluster/sqlite_ha_controller.js";
import {
  createExternalPgBridge,
  validateExternalWssUrl,
} from "../../public/__phx/cluster/external_pg_bridge.js";
import {
  buildPgFrontendMessage,
  buildStartupPacket,
  createBufferedByteReader,
  generateRandomSecretHex,
  generateScramVerifier,
  readPgClientStartup,
} from "../../public/__phx/cluster/pg_wire_scram.js";
import {
  MESH_MSG_DB_EXTERNAL_SECRET,
  MESH_MSG_SQLITE_SNAP_CHUNK,
  MESH_MSG_SQLITE_SNAP_REQ,
} from "../../public/__phx/cluster/mesh_codec.js";
import { ROOT } from "../helpers/cluster_fixtures.mjs";

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64ToBytes(s) { return new Uint8Array(Buffer.from(s, "base64")); }
function bytesToB64(b) { return Buffer.from(b).toString("base64"); }
async function hmacSha256(k, m) {
  const key = await globalThis.crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", key, m));
}
async function sha256(b) { return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", b)); }
function xorBytes(a, b) { const o = new Uint8Array(a.length); for (let i = 0; i < a.length; i++) o[i] = a[i] ^ b[i]; return o; }
function buildAuthFrame(code, extra = new Uint8Array(0)) {
  const b = new Uint8Array(4 + extra.byteLength);
  new DataView(b.buffer).setInt32(0, code, false);
  b.set(extra, 4);
  return buildPgFrontendMessage(0x52, b);
}

test("P3.1 SQLite HA VACUUM INTO capture, SHA-256 verified bulk streaming, corrupted reject, and -wal/-shm cleanup promote", async () => {
  const src = fs.readFileSync(path.join(ROOT, "public/__phx/cluster/sqlite_ha_controller.js"), "utf8");
  assert.equal(/[—–·：]/.test(src), false, "sqlite_ha_controller.js must contain zero banned punctuation");

  // Command invariants
  const vacCmd = buildSqliteVacuumSnapshotCmd({ liveDbPath: "/workspace/app/demo_dev.db", stagePath: "/tmp/s.db" });
  assert.ok(vacCmd.includes("VACUUM INTO '/tmp/s.db'"));
  const promCmd = buildSqlitePromoteStandbyCmd({ standbyPath: "/tmp/standby.db", liveDbPath: "/workspace/app/demo_dev.db" });
  assert.ok(promCmd.includes('rm -f "/workspace/app/demo_dev.db-wal" "/workspace/app/demo_dev.db-shm"'));
  assert.ok(buildSqliteFenceUpdateCmd({ allowed: true, dbEpoch: 2, ttlMs: 20_000 }).includes("deadlineMonoMs"));
  assert.ok(buildGuestSqliteFenceElixir().includes("defmodule PhxPage.DbFence"));

  // Full Primary -> Replica snapshot stream + SHA-256 verify + ack
  const fakeDbBytes = new Uint8Array(40 * 1024);
  for (let i = 0; i < fakeDbBytes.length; i += 1) fakeDbBytes[i] = (i * 17) & 0xff;
  const fakeDbB64 = Buffer.from(fakeDbBytes).toString("base64");

  const replicaEvents = [];
  const replicaExecs = [];
  let primaryCtrl;
  let replicaCtrl;

  const primaryMesh = {
    getOnlinePqcPeers: () => [{ nodeId: "bbbbbbbbbbbbbbbb", role: "web" }],
    sendDbJson: (_pid, msgType, data) => { replicaCtrl.handleMeshDbFrame({ peerId: "aaaaaaaaaaaaaaaa", msgType, data }); return true; },
    sendDbBulkChunk: async (_pid, streamId, payload) => { replicaCtrl.handleMeshDbFrame({ peerId: "aaaaaaaaaaaaaaaa", msgType: MESH_MSG_SQLITE_SNAP_CHUNK, streamId, payload }); return true; },
  };
  const replicaMesh = {
    getOnlinePqcPeers: () => [{ nodeId: "aaaaaaaaaaaaaaaa", role: "control" }],
    sendDbJson: (_pid, msgType, data) => { primaryCtrl.handleMeshDbFrame({ peerId: "bbbbbbbbbbbbbbbb", msgType, data }); return true; },
  };

  primaryCtrl = createSqliteHaController({
    getVm: () => ({ async exec() { return { exitCode: 0, stdout: `${fakeDbB64}\n` }; } }),
    getMesh: () => primaryMesh,
    getClusterId: () => "abcdef234567abcdef234567ab",
    dispatch: () => {},
  });
  replicaCtrl = createSqliteHaController({
    getVm: () => ({ async exec(_c, args) { replicaExecs.push(args[1]); return { exitCode: 0, stdout: "PHX_SQLITE_PROMOTED\n" }; } }),
    getMesh: () => replicaMesh,
    getClusterId: () => "abcdef234567abcdef234567ab",
    dispatch: (ev) => replicaEvents.push(ev),
  });

  const snap = await primaryCtrl.captureAndBroadcastSnapshot(1);
  assert.equal(snap.totalBytes, fakeDbBytes.byteLength);
  await new Promise((r) => setTimeout(r, 30));
  const seedEv = replicaEvents.find((e) => e.type === "replica_seed_ok");
  assert.ok(seedEv, "Replica must emit replica_seed_ok after SHA-256 verification");
  assert.equal(cryptoCore.isValidSystemId(seedEv.systemId), true, "SQLite HA systemId must satisfy DO PG_SYSTEM_ID_RE");
  assert.ok(replicaExecs.some((s) => s.includes("ln -sfn")), "Replica must atomically flip standby.db symlink");

  // Corrupted snapshot MUST be rejected and NOT write to disk
  const execCountBefore = replicaExecs.length;
  replicaCtrl.handleMeshDbFrame({
    peerId: "aaaaaaaaaaaaaaaa",
    msgType: MESH_MSG_SQLITE_SNAP_REQ,
    data: { op: "snap_meta", streamId: 99, dbEpoch: 1, seq: 9, sha256: "0".repeat(64), totalBytes: 4 },
  });
  replicaCtrl.handleMeshDbFrame({
    peerId: "aaaaaaaaaaaaaaaa",
    msgType: MESH_MSG_SQLITE_SNAP_CHUNK,
    streamId: 99,
    payload: new Uint8Array([1, 2, 3, 4]),
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(replicaExecs.length, execCountBefore, "Corrupted SHA-256 snapshot must never be written");

  // Promote effect cleans -wal/-shm and updates fence
  await replicaCtrl.runEffect({ type: "promote_ha_pg", opGen: 3 }, { lease: { dbEpoch: 2 }, charter: { leaseTtlMs: 20_000 }, localTimeline: 1 });
  assert.ok(replicaExecs.some((s) => s.includes("-wal")), "Promote must remove stale -wal and -shm sidecars");
  assert.ok(replicaEvents.some((e) => e.type === "promote_pg_ok"));

  primaryCtrl.stop();
  replicaCtrl.stop();
});

test("P4.1 External DB BYODB terminates SCRAM-SHA-256 in host RAM, blocks SSRF/sandbox/downgrade, and requires peer confirmation", async () => {
  const src = fs.readFileSync(path.join(ROOT, "public/__phx/cluster/external_pg_bridge.js"), "utf8");
  assert.equal(/[—–·：]/.test(src), false, "external_pg_bridge.js must contain zero banned punctuation");

  // URL & SSRF guard
  assert.equal(validateExternalWssUrl("ws://neon.tech/v2").ok, false);
  assert.equal(validateExternalWssUrl("wss://127.0.0.1/v2").ok, false);
  assert.equal(validateExternalWssUrl("wss://10.0.0.5/v2").ok, false);
  assert.equal(validateExternalWssUrl("wss://192.168.1.2/v2").ok, false);
  assert.equal(validateExternalWssUrl("wss://ep-cool.us-east-2.aws.neon.tech/v2").ok, true);

  const cloudPass = generateRandomSecretHex(20);
  const cloudVerifier = await generateScramVerifier(cloudPass);
  let lastStartupSeen = null;
  let forceCleartext = false;

  // Mock WebSocket speaking real PG17 SCRAM-SHA-256 wire protocol
  class MockPgWs {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      let srvCtrl;
      const srvRead = new ReadableStream({ start(c) { srvCtrl = c; } });
      this._pushToServer = (bytes) => srvCtrl.enqueue(new Uint8Array(bytes));
      this._closeServer = () => { try { srvCtrl.close(); } catch {} };
      const srvWrite = new WritableStream({
        write: (chunk) => {
          queueMicrotask(() => {
            if (this.readyState === 1) this.onmessage?.({ data: new Uint8Array(chunk).buffer });
          });
        },
      });
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        void (async () => {
          const r = srvRead.getReader();
          const w = srvWrite.getWriter();
          const buf = createBufferedByteReader(r);
          const startup = await readPgClientStartup(buf, w);
          lastStartupSeen = startup;
          if (forceCleartext) {
            await w.write(buildAuthFrame(3)); // cleartext downgrade attempt
            return;
          }
          const m = /^SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):(.+)$/.exec(cloudVerifier);
          const iter = Number.parseInt(m[1], 10);
          const saltB64 = m[2];
          const storedKey = b64ToBytes(m[3]);
          const serverKey = b64ToBytes(m[4]);
          await w.write(buildAuthFrame(10, enc.encode("SCRAM-SHA-256\0\0")));
          const h1 = await buf.readExact(5);
          const l1 = new DataView(h1.buffer, h1.byteOffset, 5).getInt32(1, false);
          const b1 = await buf.readExact(l1 - 4);
          const mechEnd = b1.indexOf(0);
          const initLen = new DataView(b1.buffer, b1.byteOffset + mechEnd + 1, 4).getInt32(0, false);
          const cFirstBare = dec.decode(b1.subarray(mechEnd + 5, mechEnd + 5 + initLen)).slice(3);
          const cNonce = cFirstBare.split("r=")[1];
          const sFirst = `r=${cNonce}SrvRand,s=${saltB64},i=${iter}`;
          await w.write(buildAuthFrame(11, enc.encode(sFirst)));
          const h2 = await buf.readExact(5);
          const l2 = new DataView(h2.buffer, h2.byteOffset, 5).getInt32(1, false);
          const b2 = await buf.readExact(l2 - 4);
          const cFinal = dec.decode(b2);
          const pIdx = cFinal.lastIndexOf(",p=");
          const proof = b64ToBytes(cFinal.slice(pIdx + 3));
          const authMsg = enc.encode(`${cFirstBare},${sFirst},${cFinal.slice(0, pIdx)}`);
          const cSig = await hmacSha256(storedKey, authMsg);
          const check = await sha256(xorBytes(proof, cSig));
          assert.deepEqual(Array.from(check), Array.from(storedKey));
          const sSig = await hmacSha256(serverKey, authMsg);
          await w.write(buildAuthFrame(12, enc.encode(`v=${bytesToB64(sSig)}`)));
          await w.write(buildAuthFrame(0));
          while (true) {
            const { value, done } = await r.read();
            if (done) break;
            await w.write(enc.encode(`CLOUD:${dec.decode(value)}`));
          }
        })().catch(() => {});
      });
    }
    send(data) { this._pushToServer(data); }
    close() { this.readyState = 3; this._closeServer(); this.onclose?.(); }
  }

  const cid = "abcdef234567abcdef234567ab";
  let publishedCharter = null;
  const broadcastFrames = [];
  const bridgeA = createExternalPgBridge({
    WebSocketImpl: MockPgWs,
    getClusterId: () => cid,
    getCharter: () => publishedCharter,
    getMesh: () => ({ broadcastDbJson: (msgType, data) => { broadcastFrames.push({ msgType, data }); return 1; } }),
  });

  // Sandbox origin is blocked
  const sandboxBridge = createExternalPgBridge({
    WebSocketImpl: MockPgWs,
    getClusterId: () => cid,
    isSandboxOrigin: () => true,
  });
  await assert.rejects(
    () => sandboxBridge.configureExternalDb({ wssUrl: "wss://ep.neon.tech/v2", username: "u", dbName: "d", password: "p", signAndPublishCharter: async () => {} }),
    /sandbox/i
  );

  await bridgeA.configureExternalDb({
    wssUrl: "wss://ep-cool.us-east-2.aws.neon.tech/v2",
    username: "neondb_owner",
    dbName: "neondb",
    password: cloudPass,
    signAndPublishCharter: async (fields) => { publishedCharter = fields; },
  });
  assert.equal(publishedCharter.mode, "external");
  assert.ok(publishedCharter.externalTargetHash);
  assert.equal(broadcastFrames[0].msgType, MESH_MSG_DB_EXTERNAL_SECRET);

  // Probe connect succeeds via SCRAM-SHA-256
  const probeRes = await bridgeA.connect();
  assert.equal(probeRes.ok, true);
  assert.equal(lastStartupSeen.params.user, "neondb_owner");
  assert.equal(lastStartupSeen.params.database, "neondb");

  // Cleartext downgrade is rejected strictly!
  forceCleartext = true;
  await assert.rejects(() => bridgeA.connect(), /cleartext/i);
  forceCleartext = false;

  // Peer B receives secret over PQC mesh -> MUST require per-node host confirmation before dialing!
  const bridgeB = createExternalPgBridge({
    WebSocketImpl: MockPgWs,
    getClusterId: () => cid,
    getCharter: () => publishedCharter,
  });
  bridgeB.handleMeshDbFrame({ msgType: MESH_MSG_DB_EXTERNAL_SECRET, data: broadcastFrames[0].data });
  assert.equal(bridgeB.getSnapshot().pendingHostConfirmation, true);
  await assert.rejects(() => bridgeB.connect(), /confirmation/i);

  // Confirm host on Peer B -> connects and forwards queries with dummy guest credentials rewritten in host RAM!
  bridgeB.confirmHost();
  let cliCtrl;
  let srvCtrl;
  const guestRead = new ReadableStream({ start(c) { cliCtrl = c; } });
  const bridgeRead = new ReadableStream({ start(c) { srvCtrl = c; } });
  const guestConn = {
    readable: bridgeRead,
    writable: new WritableStream({ write(x) { cliCtrl.enqueue(new Uint8Array(x)); } }),
    close() {},
  };
  void bridgeB.handleLocalAppConn(guestConn);
  srvCtrl.enqueue(buildStartupPacket({ user: "postgres", database: "dummy_local" }));
  const r = guestRead.getReader();
  const authOk = await r.read();
  assert.equal(authOk.value[0], 0x52);
  srvCtrl.enqueue(enc.encode("SELECT 42"));
  const resp = await r.read();
  assert.equal(dec.decode(resp.value), "CLOUD:SELECT 42");
  bridgeB.clear();
  bridgeA.clear();
});
