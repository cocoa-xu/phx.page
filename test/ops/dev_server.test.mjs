import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import crypto from "node:crypto";
import { createDevServer } from "../../scripts/dev_server.mjs";

function listenServer(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const addr = server.address();
      resolve(addr.port);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function rawHttpRequest(port, { method = "GET", path = "/", headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const chunks = [];
      res.on("error", reject);
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

function sendMaskedTextFrame(socket, text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x81;
    header[1] = 0x80 | len;
  } else {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  }
  const masked = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i & 3];
  socket.write(Buffer.concat([header, mask, masked]));
}

function connectRawWs(port, wsPath, origin) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString("base64");
    const socket = net.connect({ host: "127.0.0.1", port });
    let rawBuf = Buffer.alloc(0);
    let upgraded = false;
    const queue = [];
    const waiters = [];

    function pushEvent(ev) {
      if (waiters.length > 0) {
        waiters.shift()(ev);
      } else {
        queue.push(ev);
      }
    }

    function parseFrames() {
      while (rawBuf.length >= 2) {
        const opcode = rawBuf[0] & 0x0f;
        let len = rawBuf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (rawBuf.length < 4) return;
          len = rawBuf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (rawBuf.length < 10) return;
          len = Number(rawBuf.readBigUInt64BE(2));
          off = 10;
        }
        if (rawBuf.length < off + len) return;
        const payload = rawBuf.subarray(off, off + len);
        rawBuf = rawBuf.subarray(off + len);
        if (opcode === 0x1) {
          pushEvent({ type: "json", data: JSON.parse(payload.toString("utf8")) });
        } else if (opcode === 0x8) {
          const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1005;
          pushEvent({ type: "close", code });
        }
      }
    }

    socket.once("connect", () => {
      socket.write(
        `GET ${wsPath} HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${port}\r\n` +
          `Upgrade: websocket\r\n` +
          `Connection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${key}\r\n` +
          `Sec-WebSocket-Version: 13\r\n` +
          (origin ? `Origin: ${origin}\r\n` : "") +
          `\r\n`
      );
    });

    socket.on("data", (chunk) => {
      rawBuf = Buffer.concat([rawBuf, chunk]);
      if (!upgraded) {
        const hdrEnd = rawBuf.indexOf("\r\n\r\n");
        if (hdrEnd === -1) return;
        const hdrText = rawBuf.subarray(0, hdrEnd).toString("utf8");
        const statusLine = hdrText.split("\r\n")[0];
        const statusCode = Number(statusLine.split(" ")[1]);
        rawBuf = rawBuf.subarray(hdrEnd + 4);
        if (statusCode !== 101) {
          socket.destroy();
          resolve({ status: statusCode, socket: null });
          return;
        }
        upgraded = true;
        parseFrames();
        resolve({
          status: 101,
          socket,
          sendJson(obj) {
            sendMaskedTextFrame(socket, JSON.stringify(obj));
          },
          nextEvent(timeoutMs = 3000) {
            if (queue.length > 0) return Promise.resolve(queue.shift());
            return new Promise((res, rej) => {
              const t = setTimeout(() => rej(new Error("WS event timeout")), timeoutMs);
              waiters.push((ev) => {
                clearTimeout(t);
                res(ev);
              });
            });
          },
          close() {
            socket.destroy();
          },
        });
        return;
      }
      parseFrames();
    });
    socket.on("error", reject);
  });
}

test("dev_server blocks ?__vm and ?__dbg with 503 no-store", async () => {
  const { server } = createDevServer({ port: 0 });
  const port = await listenServer(server);
  try {
    const r1 = await rawHttpRequest(port, { path: "/?__vm=1" });
    assert.equal(r1.status, 503);
    assert.equal(r1.headers["cache-control"], "no-store");

    const r2 = await rawHttpRequest(port, { path: "/ide.html?__dbg=1" });
    assert.equal(r2.status, 503);
  } finally {
    await closeServer(server);
  }
});

test("dev_server /__pkg and /__git enforce SSRF validation, 504 timeout, and streaming byte-cap destroy", async () => {
  const origFetch = globalThis.fetch;
  const { server } = createDevServer({
    port: 0,
    proxyTimeoutMs: 120,
    maxPkgBytes: 256,
    maxGitBytes: 256,
  });
  const port = await listenServer(server);
  try {
    // 1. SSRF / invalid paths rejected before upstream fetch
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls += 1;
      return new Response("should not run", { status: 200 });
    };

    const badPkg = await rawHttpRequest(port, { path: "/__pkg/hex/../../etc/passwd" });
    assert.equal(badPkg.status, 400);
    const badGit = await rawHttpRequest(port, { path: "/__git/github/owner/repo/tar.gz/main?extra=1" });
    assert.equal(badGit.status, 400);
    const badMethod = await rawHttpRequest(port, { method: "POST", path: "/__pkg/hex/packages/jason" });
    assert.equal(badMethod.status, 405);
    assert.equal(fetchCalls, 0);

    // 2. Allowed GitHub archive returns X-Phx-Git-Host and sanitized headers
    globalThis.fetch = async (url, init) => {
      assert.equal(url, "https://codeload.github.com/phoenixframework/phoenix/tar.gz/v1.7.0");
      assert.equal(init.headers.get("Cookie"), null);
      return new Response("hello-tar", {
        status: 200,
        headers: { "Content-Type": "application/gzip", "Set-Cookie": "evil=1" },
      });
    };
    const okGit = await rawHttpRequest(port, {
      path: "/__git/github/phoenixframework/phoenix/tar.gz/v1.7.0",
      headers: { Cookie: "secret=1", Origin: `http://127.0.0.1:${port}` },
    });
    assert.equal(okGit.status, 200);
    assert.equal(okGit.headers["x-phx-git-host"], "codeload.github.com");
    assert.equal(okGit.headers["set-cookie"], undefined);
    assert.equal(okGit.headers["access-control-allow-origin"], `http://127.0.0.1:${port}`);
    assert.equal(okGit.body, "hello-tar");

    // 3. Disallowed upstream redirect blocked with 502
    globalThis.fetch = async () =>
      new Response(null, { status: 302, headers: { Location: "https://evil.example/pkg.tar" } });
    const badRedir = await rawHttpRequest(port, { path: "/__pkg/hex/tarballs/jason-1.4.4.tar" });
    assert.equal(badRedir.status, 502);

    // 4. Slow upstream triggers AbortController -> 504 Gateway Timeout
    globalThis.fetch = async (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener("abort", () => reject(new Error("aborted")));
      });
    const timedOut = await rawHttpRequest(port, { path: "/__pkg/hex/packages/jason" });
    assert.equal(timedOut.status, 504);

    // 5. Streaming overflow beyond maxPkgBytes aborts and destroys response
    let aborted = false;
    globalThis.fetch = async (_url, init) => {
      init.signal.addEventListener("abort", () => {
        aborted = true;
      });
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new Uint8Array(150));
          controller.enqueue(new Uint8Array(150));
          controller.close();
        },
      });
      return new Response(stream, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
    };
    await assert.rejects(
      () => rawHttpRequest(port, { path: "/__pkg/hex/tarballs/big-1.0.0.tar" }),
      /socket hang up|ECONNRESET|aborted/i
    );
    assert.equal(aborted, true);
  } finally {
    globalThis.fetch = origFetch;
    await closeServer(server);
  }
});

test("dev_server /__signal routes room and cluster upgrades through shared protocol.js DO", async () => {
  const { server } = createDevServer({ port: 0 });
  const port = await listenServer(server);
  const origin = `http://127.0.0.1:${port}`;
  try {
    // Disallowed origin rejected with 403
    const badOrigin = await connectRawWs(port, "/__signal?room=abcdefghijkl1234", "https://evil.example");
    assert.equal(badOrigin.status, 403);

    // Missing query rejected with 400
    const missingRoom = await connectRawWs(port, "/__signal", origin);
    assert.equal(missingRoom.status, 400);

    // 1-to-N room signaling via protocol.js DO
    const roomId = "devRoomTest123456";
    const hostWs = await connectRawWs(port, `/__signal?room=${roomId}&role=host`, origin);
    assert.equal(hostWs.status, 101);
    hostWs.sendJson({ type: "host-open", roomId });
    const ready = await hostWs.nextEvent();
    assert.equal(ready.type, "json");
    assert.equal(ready.data.type, "room-ready");
    assert.equal(ready.data.roomId, roomId);

    const viewerWs = await connectRawWs(port, `/__signal?room=${roomId}&role=viewer`, origin);
    assert.equal(viewerWs.status, 101);
    viewerWs.sendJson({ type: "viewer-join", roomId });
    const joined = await viewerWs.nextEvent();
    const peerJoined = await hostWs.nextEvent();
    assert.equal(joined.data.type, "joined");
    assert.equal(peerJoined.data.type, "peer-joined");
    assert.equal(peerJoined.data.peerId, joined.data.peerId);

    // Star topology: host sends offer -> viewer admitted -> viewer answers host
    hostWs.sendJson({
      type: "signal",
      to: joined.data.peerId,
      payload: { type: "offer", sdp: "v=0\r\n" },
    });
    const offerEv = await viewerWs.nextEvent();
    assert.equal(offerEv.data.type, "signal");
    assert.equal(offerEv.data.payload.type, "offer");

    viewerWs.sendJson({
      type: "signal",
      to: "host",
      payload: { type: "answer", sdp: "v=0\r\n" },
    });
    const answerEv = await hostWs.nextEvent();
    assert.equal(answerEv.data.type, "signal");
    assert.equal(answerEv.data.from, joined.data.peerId);

    // Host close sends host-offline to viewer
    hostWs.sendJson({ type: "host-close" });
    const offlineEv = await viewerWs.nextEvent();
    assert.equal(offlineEv.data.type, "host-offline");
    hostWs.close();
    viewerWs.close();

    // Cluster upgrade receives cluster-challenge
    const clusterId = "a234567b234567c234567d2345";
    const nodeWs = await connectRawWs(port, `/__signal?cluster=${clusterId}&role=node`, origin);
    assert.equal(nodeWs.status, 101);
    const challenge = await nodeWs.nextEvent();
    assert.equal(challenge.data.type, "cluster-challenge");
    assert.equal(challenge.data.clusterId, clusterId);
    nodeWs.close();
  } finally {
    await closeServer(server);
  }
});
