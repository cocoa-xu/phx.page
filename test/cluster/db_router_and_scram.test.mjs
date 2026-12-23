import test from "node:test";
import assert from "node:assert/strict";

import {
  PG_CANCEL_REQUEST,
  PG_SSL_REQUEST,
  buildPgFrontendMessage,
  buildStartupPacket,
  createBufferedByteReader,
  generateRandomSecretHex,
  generateScramVerifier,
  readPgClientStartup,
  terminatePgBackendAuth,
} from "../../public/__phx/cluster/pg_wire_scram.js";
import { createDbRouter, createLeaseRenewDriver } from "../../public/__phx/cluster/db_router.js";
import {
  POSTGRES_HA_APP_PORT,
  POSTGRES_HA_REPL_PORT,
} from "../../public/__phx/cluster/mesh_codec.js";
import {
  buildBasebackupReplicaCmd,
  buildInitHaPrimaryCmd,
  buildPromoteReplicaCmd,
  buildWriteLineageCmd,
  haPaths,
  renderPhxHaConf,
  renderPhxHbaConf,
} from "../../public/__phx/cluster/pg_ha_commands.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

function makeDuplexPair() {
  let cA;
  let cB;
  let closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    try { cA?.close(); } catch {}
    try { cB?.close(); } catch {}
  };
  return {
    a: {
      readable: new ReadableStream({ start(c) { cA = c; }, cancel() { close(); } }),
      writable: new WritableStream({
        write(chunk) { if (!closed) cB.enqueue(new Uint8Array(chunk)); },
        close() { try { cB?.close(); } catch {} },
      }),
      close,
    },
    b: {
      readable: new ReadableStream({ start(c) { cB = c; }, cancel() { close(); } }),
      writable: new WritableStream({
        write(chunk) { if (!closed) cA.enqueue(new Uint8Array(chunk)); },
        close() { try { cA?.close(); } catch {} },
      }),
      close,
    },
    isClosed: () => closed,
  };
}

function buildAuthFrame(code, extraBytes = new Uint8Array(0)) {
  const body = new Uint8Array(4 + extraBytes.byteLength);
  new DataView(body.buffer).setInt32(0, code, false);
  body.set(extraBytes, 4);
  return buildPgFrontendMessage(0x52, body);
}

async function hmacSha256(keyBytes, msgBytes) {
  const k = await globalThis.crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await globalThis.crypto.subtle.sign("HMAC", k, msgBytes));
}

async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

function xorBytes(a, b) {
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i += 1) out[i] = a[i] ^ b[i];
  return out;
}

function b64ToBytes(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

// Genuine RFC 5802 SCRAM-SHA-256 server verifying against a generateScramVerifier string
async function runMockScramPgServer(conn, verifierStr, { onStartup, onAfterAuth } = {}) {
  const reader = conn.readable.getReader();
  const writer = conn.writable.getWriter();
  const buf = createBufferedByteReader(reader);
  const startup = await readPgClientStartup(buf, writer);
  onStartup?.(startup);
  if (startup.kind !== "startup") {
    conn.close();
    return;
  }

  // Parse SCRAM-SHA-256$iter:salt$storedKey:serverKey
  const m = /^SCRAM-SHA-256\$(\d+):([^$]+)\$([^:]+):(.+)$/.exec(verifierStr);
  assert.ok(m, "Valid SCRAM verifier");
  const iter = Number.parseInt(m[1], 10);
  const saltB64 = m[2];
  const storedKey = b64ToBytes(m[3]);
  const serverKey = b64ToBytes(m[4]);

  // Send AuthenticationSASL (code 10) offering SCRAM-SHA-256 (split in tiny fragments to test parser!)
  const saslFrame = buildAuthFrame(10, enc.encode("SCRAM-SHA-256\0\0"));
  for (let i = 0; i < saslFrame.length; i += 2) {
    await writer.write(saslFrame.subarray(i, i + 2));
  }

  // Read SASLInitialResponse ('p')
  const h1 = await buf.readExact(5);
  assert.equal(h1[0], 0x70);
  const l1 = new DataView(h1.buffer, h1.byteOffset, 5).getInt32(1, false);
  const b1 = await buf.readExact(l1 - 4);
  const mechEnd = b1.indexOf(0);
  assert.equal(dec.decode(b1.subarray(0, mechEnd)), "SCRAM-SHA-256");
  const initLen = new DataView(b1.buffer, b1.byteOffset + mechEnd + 1, 4).getInt32(0, false);
  const clientFirst = dec.decode(b1.subarray(mechEnd + 5, mechEnd + 5 + initLen));
  const clientFirstBare = clientFirst.slice(3); // strip "n,,"
  const cNonce = clientFirstBare.split("r=")[1];
  const combinedNonce = `${cNonce}ServerNonceXYZ`;
  const serverFirst = `r=${combinedNonce},s=${saltB64},i=${iter}`;
  await writer.write(buildAuthFrame(11, enc.encode(serverFirst)));

  // Read SASLResponse ('p')
  const h2 = await buf.readExact(5);
  assert.equal(h2[0], 0x70);
  const l2 = new DataView(h2.buffer, h2.byteOffset, 5).getInt32(1, false);
  const b2 = await buf.readExact(l2 - 4);
  const clientFinal = dec.decode(b2);
  const pIdx = clientFinal.lastIndexOf(",p=");
  const clientFinalWithoutProof = clientFinal.slice(0, pIdx);
  const clientProof = b64ToBytes(clientFinal.slice(pIdx + 3));

  const authMsg = enc.encode(`${clientFirstBare},${serverFirst},${clientFinalWithoutProof}`);
  const clientSig = await hmacSha256(storedKey, authMsg);
  const recoveredClientKey = xorBytes(clientProof, clientSig);
  const checkStored = await sha256(recoveredClientKey);
  assert.deepEqual(Array.from(checkStored), Array.from(storedKey), "SCRAM client proof must verify");

  const serverSig = await hmacSha256(serverKey, authMsg);
  await writer.write(buildAuthFrame(12, enc.encode(`v=${bytesToB64(serverSig)}`)));
  await writer.write(buildAuthFrame(0)); // AuthenticationOk
  await onAfterAuth?.(reader, writer, buf);
}

test("M4.1 Web Crypto SCRAM-SHA-256 verifier + terminator succeeds with fragmented frames and rejects cleartext downgrade", async () => {
  const password = generateRandomSecretHex(20);
  const verifier = await generateScramVerifier(password);

  // Full SCRAM-SHA-256 round-trip
  const pipe = makeDuplexPair();
  const outChunks = [];
  const clientSink = new WritableStream({ write(c) { outChunks.push(new Uint8Array(c)); } }).getWriter();
  let seenStartup = null;
  const serverDone = runMockScramPgServer(pipe.b, verifier, {
    onStartup: (s) => { seenStartup = s; },
    onAfterAuth: async () => { pipe.b.close(); },
  });

  const upWriter = pipe.a.writable.getWriter();
  await upWriter.write(buildStartupPacket({ user: "phx_app", database: "demo_dev" }));
  const upBuf = createBufferedByteReader(pipe.a.readable.getReader());
  const res = await terminatePgBackendAuth({
    upstreamBufReader: upBuf,
    upstreamWriter: upWriter,
    clientWriter: clientSink,
    password,
    allowedAuth: ["scram-sha-256"],
  });
  await serverDone;
  assert.equal(res.ok, true);
  assert.equal(seenStartup.params.user, "phx_app");
  // Client received AuthenticationOk ('R' len=8 code=0)
  assert.equal(outChunks.length, 1);
  assert.equal(outChunks[0][0], 0x52);
  assert.equal(new DataView(outChunks[0].buffer).getInt32(5, false), 0);

  // Cleartext downgrade rejected strictly
  const downPipe = makeDuplexPair();
  const downSink = new WritableStream({ write() {} }).getWriter();
  const srvW = downPipe.b.writable.getWriter();
  await srvW.write(buildAuthFrame(3)); // AuthenticationCleartextPassword
  const downRes = await terminatePgBackendAuth({
    upstreamBufReader: createBufferedByteReader(downPipe.a.readable.getReader()),
    upstreamWriter: downPipe.a.writable.getWriter(),
    clientWriter: downSink,
    password,
    allowedAuth: ["scram-sha-256"],
  });
  assert.equal(downRes.ok, false);
  assert.match(downRes.error, /cleartext/i);
  downPipe.a.close();
});

test("M4.2 db_router serving-side SCRAM rewrite + SSLRequest 'N' + per-chunk lease fencing mid-stream", async () => {
  const password = generateRandomSecretHex(20);
  const verifier = await generateScramVerifier(password);
  let leaseValid = true;
  let capturedStartup = null;
  let serverReceivedAfterAuth = [];

  const mockVm = {
    async connect(port) {
      assert.equal(port, POSTGRES_HA_APP_PORT);
      const pair = makeDuplexPair();
      void runMockScramPgServer(pair.b, verifier, {
        onStartup: (s) => { capturedStartup = s; },
        onAfterAuth: async (r, w, buf) => {
          const rem = buf.takeRemainder();
          if (rem.byteLength) serverReceivedAfterAuth.push(dec.decode(rem));
          while (true) {
            const { value, done } = await r.read();
            if (done) break;
            const text = dec.decode(value);
            serverReceivedAfterAuth.push(text);
            await w.write(enc.encode(`ECHO:${text}`));
          }
        },
      });
      return pair.a;
    },
  };

  const router = createDbRouter({
    getVm: () => mockVm,
    getLocalNodeId: () => "aaaaaaaaaaaaaaaa",
    isLeaseValid: () => leaseValid,
  });
  router.setRoute({
    target: "local",
    dbName: "example_task_board_dev",
    appPassword: password,
    allowReplIngress: true,
  });

  const clientPair = makeDuplexPair();
  router.handleLocalAppConn(clientPair.b);

  const cw = clientPair.a.writable.getWriter();
  const cr = clientPair.a.readable.getReader();

  // Send SSLRequest first -> router replies 'N' (0x4e)
  const sslReq = new Uint8Array(8);
  new DataView(sslReq.buffer).setInt32(0, 8, false);
  new DataView(sslReq.buffer).setInt32(4, PG_SSL_REQUEST, false);
  await cw.write(sslReq);
  const sslResp = await cr.read();
  assert.equal(sslResp.value[0], 0x4e);

  // Send dummy guest startup -> router rewrites to user=phx_app, database=example_task_board_dev
  await cw.write(buildStartupPacket({ user: "postgres", database: "wrong_db", application_name: "ecto" }));
  const authOk = await cr.read();
  assert.equal(authOk.value[0], 0x52);
  assert.equal(capturedStartup.params.user, "phx_app");
  assert.equal(capturedStartup.params.database, "example_task_board_dev");
  assert.equal(capturedStartup.params.application_name, "ecto");

  // Exchange query while lease valid
  await cw.write(enc.encode("SELECT 1"));
  const echo = await cr.read();
  assert.equal(dec.decode(echo.value), "ECHO:SELECT 1");

  // Expire lease mid-stream -> next chunk MUST synchronously fence & NEVER reach PG!
  leaseValid = false;
  await cw.write(enc.encode("INSERT INTO forbidden")).catch(() => {});
  const afterFence = await cr.read();
  assert.equal(afterFence.done, true, "Client stream must close immediately on lease expiry");
  assert.equal(serverReceivedAfterAuth.includes("INSERT INTO forbidden"), false, "Fenced write MUST NOT reach PG");

  router.destroy();
});

test("M4.3 db_router enforces D6 port 5434 ACL, blocks replication on 5433, blocks self-loop, and bounds switchover pause queue", async () => {
  let vmConnects = 0;
  const mockVm = {
    async connect() {
      vmConnects += 1;
      const p = makeDuplexPair();
      // Echo startup immediately so valid 5434 test proves passthrough
      void (async () => {
        const r = p.b.readable.getReader();
        const w = p.b.writable.getWriter();
        const first = await r.read();
        if (!first.done) await w.write(enc.encode("REPL_OK"));
        p.b.close();
      })();
      return p.a;
    },
  };

  let remoteCalls = 0;
  const router = createDbRouter({
    getVm: () => mockVm,
    getLocalNodeId: () => "aaaaaaaaaaaaaaaa",
    isLeaseValid: () => true,
    openRemoteAppStream: (nodeId, port, conn) => {
      remoteCalls += 1;
      conn.close();
      return remoteCalls;
    },
  });
  router.setRoute({
    target: "local",
    dbName: "example_task_board_dev",
    appPassword: "supersecretpassword",
    allowReplIngress: true,
  });

  // 1. D6: Port 5434 rejects phx_app
  const badRepl = router.handleInboundMeshStream(null, 1, POSTGRES_HA_REPL_PORT);
  await badRepl.writable.getWriter().write(buildStartupPacket({ user: "phx_app", database: "postgres" }));
  const badChunk = await badRepl.readable.getReader().read();
  assert.equal(badChunk.value[0], 0x45, "Port 5434 must return PG ErrorResponse for non-phx_repl");
  assert.equal(vmConnects, 0);

  // 2. D6: Port 5434 rejects phx_repl targeting app DB (must be replication=... OR database=postgres)
  const badDbRepl = router.handleInboundMeshStream(null, 2, POSTGRES_HA_REPL_PORT);
  await badDbRepl.writable.getWriter().write(buildStartupPacket({ user: "phx_repl", database: "example_task_board_dev" }));
  const badDbChunk = await badDbRepl.readable.getReader().read();
  assert.equal(badDbChunk.value[0], 0x45);
  assert.equal(vmConnects, 0);

  // 3. D6: Port 5434 ALLOWS phx_repl with database=postgres (pg_rewind) AND replication=database
  for (const params of [
    { user: "phx_repl", database: "postgres" },
    { user: "phx_repl", replication: "database" },
  ]) {
    const okRepl = router.handleInboundMeshStream(null, 3, POSTGRES_HA_REPL_PORT);
    await okRepl.writable.getWriter().write(buildStartupPacket(params));
    const okChunk = await okRepl.readable.getReader().read();
    assert.equal(dec.decode(okChunk.value), "REPL_OK");
  }
  assert.equal(vmConnects, 2);

  // 4. App port 5433 rejects replication=...
  const badApp = router.handleInboundMeshStream(null, 4, POSTGRES_HA_APP_PORT);
  await badApp.writable.getWriter().write(buildStartupPacket({ user: "phx_app", replication: "database" }));
  const badAppChunk = await badApp.readable.getReader().read();
  assert.equal(badAppChunk.value[0], 0x45);

  // 5. Self-loop blocker: remote target == localNodeId never calls openRemoteAppStream
  router.setRoute({ target: "remote", remotePrimary: "aaaaaaaaaaaaaaaa" });
  const loopPair = makeDuplexPair();
  router.handleLocalAppConn(loopPair.b);
  const loopErr = await loopPair.a.readable.getReader().read();
  assert.equal(loopErr.value[0], 0x45);
  assert.equal(remoteCalls, 0);

  // 6. Switchover pause queue bounded at 32 and drains to new remote primary
  router.setRoute({ target: "local", paused: true });
  const queuedPairs = [];
  for (let i = 0; i < 32; i += 1) {
    const p = makeDuplexPair();
    queuedPairs.push(p);
    router.handleLocalAppConn(p.b);
  }
  assert.equal(router.getState().pausedQueueLen, 32);
  // 33rd rejected immediately with 57P03
  const overflow = makeDuplexPair();
  router.handleLocalAppConn(overflow.b);
  const overflowErr = await overflow.a.readable.getReader().read();
  assert.equal(overflowErr.value[0], 0x45);

  // Unpause onto new remote primary -> drains all 32
  router.setRoute({ target: "remote", remotePrimary: "bbbbbbbbbbbbbbbb", paused: false });
  assert.equal(router.getState().pausedQueueLen, 0);
  assert.equal(remoteCalls, 32);

  // CancelRequest parsing check
  const cancelBuf = new Uint8Array(16);
  const cdv = new DataView(cancelBuf.buffer);
  cdv.setInt32(0, 16, false);
  cdv.setInt32(4, PG_CANCEL_REQUEST, false);
  cdv.setInt32(8, 1234, false);
  cdv.setInt32(12, 5678, false);
  const cp = makeDuplexPair();
  await cp.a.writable.getWriter().write(cancelBuf);
  const parsedCancel = await readPgClientStartup(createBufferedByteReader(cp.b.readable.getReader()), cp.b.writable.getWriter());
  assert.equal(parsedCancel.kind, "cancel");
  assert.equal(parsedCancel.pid, 1234);
  assert.equal(parsedCancel.secret, 5678);

  router.destroy();
});

test("M4.4 createLeaseRenewDriver ticks and stops cleanly; pg_ha_commands builds isolated non-pg-env commands & external D5 lineage path", async () => {
  let ticks = 0;
  const driver = createLeaseRenewDriver({ intervalMs: 500, onTick: () => { ticks += 1; } });
  driver.start();
  assert.equal(driver.isRunning(), true);
  driver.stop();
  assert.equal(driver.isRunning(), false);
  assert.equal(ticks, 0);

  const cid = "abcdef234567abcdef234567ab";
  const nid = "5s4awlrtgy6dwvqy";
  const paths = haPaths(cid);
  assert.equal(paths.sockDir, `/run/phx_ha/${cid}`);
  assert.equal(paths.lineagePath(nid), `/data/databases/postgres/17/ha/${cid}/lineage_${nid}.json`);
  assert.equal(paths.lineagePath(nid).includes("/current/"), false, "D5: lineage MUST live outside PGDATA");

  const initCmd = buildInitHaPrimaryCmd({
    clusterId: cid,
    dbName: "example_task_board_dev",
    appScramVerifier: "SCRAM-SHA-256$4096:abc$def:ghi",
    replScramVerifier: "SCRAM-SHA-256$4096:abc$def:ghi",
    sourceMainDbName: "example_task_board_dev",
  });
  assert.equal(initCmd.includes("pg-env.sh"), false, "NEVER source pg-env.sh in HA commands");
  assert.ok(initCmd.includes("chmod 0700"));

  const conf = renderPhxHaConf({ sockDir: paths.sockDir, shmWritable: false, useTmpfs: true, syncStandbyName: "rep_5s4awlrtgy6dwvqy" });
  assert.ok(conf.includes("dynamic_shared_memory_type = 'mmap'"));
  assert.ok(conf.includes("max_slot_wal_keep_size = '16MB'"));
  assert.ok(conf.includes(`synchronous_standby_names = 'FIRST 1 ("rep_5s4awlrtgy6dwvqy")'`));

  const hba = renderPhxHbaConf("example_task_board_dev");
  assert.ok(hba.includes("local   all             postgres                                peer"));
  assert.ok(hba.includes("host    postgres        phx_repl        127.0.0.1/32            scram-sha-256"));

  const bbCmd = buildBasebackupReplicaCmd({
    clusterId: cid,
    nodeId: nid,
    replPort: 19101,
    replPassword: "secretreplpassword",
    expectedSystemId: "7451829301928374651",
    dbName: "example_task_board_dev",
  });
  assert.equal(bbCmd.includes("pg-env.sh"), false);

  const promCmd = buildPromoteReplicaCmd({
    clusterId: cid,
    dbName: "example_task_board_dev",
    appScramVerifier: "SCRAM-SHA-256$4096:abc$def:ghi",
    peerNodeIds: [nid],
  });
  assert.equal(promCmd.includes("pg-env.sh"), false);

  const linCmd = buildWriteLineageCmd({ clusterId: cid, nodeId: nid, lineage: { systemId: "123", timeline: 1 } });
  assert.ok(linCmd.includes(`lineage_${nid}.json`));

  assert.throws(() => haPaths("bad-cluster-id"), /Invalid clusterId/);
});
