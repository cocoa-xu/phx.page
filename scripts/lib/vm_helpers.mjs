import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";

export function resolveUnkernelNode(rootDir) {
  if (process.env.UNKERNEL_NODE) return process.env.UNKERNEL_NODE;
  const unkernelDir =
    process.env.UNKERNEL_DIR ||
    (fs.existsSync(path.join(rootDir, "node_modules/unkernel"))
      ? path.join(rootDir, "node_modules/unkernel")
      : path.resolve(rootDir, "../unkernel"));
  return path.join(unkernelDir, "dist/node.mjs");
}

export async function importUnkernelNode(rootDir) {
  return import(pathToFileURL(resolveUnkernelNode(rootDir)).href);
}

export function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(4 * 1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

export function createSparseFile(filePath, bytes) {
  const fd = fs.openSync(filePath, "w");
  try {
    fs.ftruncateSync(fd, bytes);
  } finally {
    fs.closeSync(fd);
  }
}

export function parseMemInfo(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const m = /^(\w+):\s+(\d+)\s+kB/.exec(line);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}

export async function readMemInfo(vm) {
  const r = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  return parseMemInfo(r.stdout || "");
}

export function parseSseOrJson(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {}
  }
  let last = null;
  for (const line of trimmed.split(/\r?\n/)) {
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (!payload) continue;
      try {
        last = JSON.parse(payload);
      } catch {}
    }
  }
  return last;
}

export async function waitForHttp(vm, url, timeoutMs = 120000, { pollMs = 150, tailLogOnTimeout = false } = {}) {
  const t0 = performance.now();
  let lastInfo = "no response";
  while (performance.now() - t0 < timeoutMs) {
    try {
      const r = await vm.fetch(url);
      const text = await r.text();
      lastInfo = `HTTP ${r.status} (${text.slice(0, 240).replace(/\s+/g, " ")})`;
      if (r.status >= 200 && r.status < 500) {
        return { ms: Math.round(performance.now() - t0), status: r.status, text };
      }
    } catch (err) {
      lastInfo = err?.message || String(err);
    }
    await new Promise((r) => setTimeout(r, pollMs));
  }
  if (tailLogOnTimeout) {
    const log = await vm
      .exec("tail", ["-n", "60", "/tmp/phoenix.log"], { user: "root" })
      .catch(() => ({ stdout: "" }));
    throw new Error(`Timeout waiting for ${url} (${lastInfo})\n${log.stdout || ""}`);
  }
  throw new Error(`Timed out waiting for ${url} after ${timeoutMs}ms (last ${lastInfo})`);
}

export async function tidewaveRpc(vm, id, method, params, sessionId = null) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  };
  if (sessionId) headers["mcp-session-id"] = sessionId;
  const resp = await vm.fetch("http://127.0.0.1:4000/tidewave/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await resp.text();
  return {
    status: resp.status,
    sessionId: resp.headers?.get?.("mcp-session-id") || sessionId,
    text,
    json: parseSseOrJson(text),
  };
}

export function extractMcpText(res) {
  const parts = res?.json?.result?.content;
  if (Array.isArray(parts)) {
    return parts.map((p) => (typeof p?.text === "string" ? p.text : "")).join("\n");
  }
  return res?.text || "";
}

export async function startTcpBridge(vm, guestPort) {
  const server = net.createServer((sock) => {
    let guest = null;
    let writer = null;
    let reader = null;
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { sock.destroy(); } catch {}
      try { reader?.cancel().catch(() => {}); } catch {}
      try { writer?.close().catch(() => {}); } catch {}
      try { guest?.close().catch(() => {}); } catch {}
    };

    sock.pause();
    vm.connect(guestPort)
      .then(async (g) => {
        guest = g;
        writer = g.writable.getWriter();
        reader = g.readable.getReader();

        sock.on("data", (chunk) => {
          sock.pause();
          writer
            .write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
            .then(() => {
              if (!closed) sock.resume();
            })
            .catch(cleanup);
        });
        sock.on("end", () => {
          writer?.close().catch(() => {});
        });
        sock.on("error", cleanup);
        sock.on("close", cleanup);
        sock.resume();

        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!sock.destroyed) {
              const ok = sock.write(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
              if (!ok) await new Promise((r) => sock.once("drain", r));
            }
          }
        } catch {}
        if (!sock.destroyed) sock.end();
        cleanup();
      })
      .catch(cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return { server, port: server.address().port };
}

export class CdpClient {
  constructor(url) {
    this.url = url;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.eventWaiters = [];
  }

  async connect(timeoutMs = 15000) {
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url);
      this.ws = ws;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error(`CDP WebSocket timeout ${this.url}`));
      }, timeoutMs);

      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener("error", (ev) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error ${ev.message || "connection failed"}`));
      });
      ws.addEventListener("message", (ev) => {
        const msg = JSON.parse(
          typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8")
        );
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(p.timer);
          if (msg.error) p.reject(new Error(`CDP error (${msg.error.code}) ${msg.error.message}`));
          else p.resolve(msg.result);
        } else if (msg.method) {
          const rest = [];
          for (const w of this.eventWaiters) {
            if (w.method === msg.method) {
              clearTimeout(w.timer);
              w.resolve(msg.params);
            } else {
              rest.push(w);
            }
          }
          this.eventWaiters = rest;
        }
      });
      ws.addEventListener("close", () => {
        for (const p of this.pending.values()) {
          clearTimeout(p.timer);
          p.reject(new Error("CDP WebSocket closed"));
        }
        this.pending.clear();
      });
    });
  }

  send(method, params = {}, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  waitForEvent(method, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const w = {
        method,
        resolve,
        timer: setTimeout(() => {
          this.eventWaiters = this.eventWaiters.filter((x) => x !== w);
          reject(new Error(`Timeout waiting for CDP event ${method}`));
        }, timeoutMs),
      };
      this.eventWaiters.push(w);
    });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

export function redactSecret(message, secret) {
  let out = String(message || "");
  if (secret && typeof secret === "string") {
    out = out.split(secret).join("[REDACTED]");
  }
  out = out.replace(/(\/accounts\/)[0-9a-f]{32}(\/)/gi, "$1[REDACTED]$2");
  return out;
}

export function copyLddDepsShellSnippet(destLibDir, skipExistingDirs = []) {
  const skipChecks = [...skipExistingDirs, destLibDir]
    .map((dir) => `    [ -e "${dir}/$base" ] && continue`)
    .join("\n");
  return [
    "copy_ldd_deps() {",
    '  for bin in "$@"; do',
    '    [ -f "$bin" ] || continue',
    "    ldd \"$bin\" 2>/dev/null | grep '=> /' | awk '{print $3}'",
    "  done | sort -u | while read -r lib; do",
    '    [ -f "$lib" ] || continue',
    '    base=$(basename "$lib")',
    '    case "$base" in',
    "      libc.so*|libm.so*|libdl.so*|librt.so*|libpthread.so*|libresolv.so*|libgcc_s.so*|libstdc++.so*|ld-linux*) continue ;;",
    "    esac",
    skipChecks,
    `    cp -L "$lib" "${destLibDir}/$base" 2>/dev/null || true`,
    "  done",
    "}",
  ].join("\n");
}
