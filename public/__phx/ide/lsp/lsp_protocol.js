// Pure LSP JSON-RPC Content-Length framing, URI/position helpers, hover LRU,
// document sync tracking, and diagnostics/hover/completion/definition transforms.

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

export const MAX_LSP_MESSAGE_BYTES = 64 * 1024 * 1024;
export const MAX_LSP_HEADER_BYTES = 64 * 1024;
export const HOVER_CACHE_MAX = 200;

export const COMP_KIND_MAP = {
  2: "method", 3: "function", 4: "function", 5: "property", 6: "variable",
  7: "class", 8: "interface", 9: "namespace", 10: "property", 14: "keyword",
  15: "text", 21: "constant", 22: "type",
};

export function buildInitializeParams() {
  return {
    processId: null,
    rootUri: "file:///workspace/app",
    workspaceFolders: [{ uri: "file:///workspace/app", name: "app" }],
    capabilities: {
      window: { workDoneProgress: true },
      textDocument: {
        synchronization: { didSave: true },
        hover: { contentFormat: ["markdown", "plaintext"] },
        completion: {
          completionItem: {
            snippetSupport: false,
            documentationFormat: ["markdown", "plaintext"],
          },
        },
        definition: { linkSupport: true },
        formatting: {},
        publishDiagnostics: {},
      },
    },
  };
}

export function buildDidChangeConfigParams(isLowRam) {
  return {
    settings: {
      elixirExecutablePath: "/opt/phx/bin/expert-elixir-wrapper",
      erlangExecutablePath: "/opt/livemd/erlang/bin/erl",
      autoFetchDependencies: false,
      compileOnType: !isLowRam,
      logLevel: "warning",
      fileLogLevel: "error",
      workspaceSymbols: { minQueryLength: 2 },
    },
  };
}

export function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export function encodeLspFrame(obj) {
  const payload = utf8Enc.encode(JSON.stringify(obj));
  const header = utf8Enc.encode(`Content-Length: ${payload.byteLength}\r\n\r\n`);
  return concatBytes(header, payload);
}

export function findHeaderEndInChunks(chunks, chunkIdx, headOff, maxHeaderBytes) {
  let matched = 0;
  let pos = 0;
  const limit = maxHeaderBytes + 4;
  for (let ci = chunkIdx; ci < chunks.length; ci++) {
    const c = chunks[ci];
    const start = ci === chunkIdx ? headOff : 0;
    for (let i = start; i < c.byteLength; i++) {
      const b = c[i];
      if (matched === 0) {
        matched = b === 13 ? 1 : 0;
      } else if (matched === 1) {
        matched = b === 10 ? 2 : b === 13 ? 1 : 0;
      } else if (matched === 2) {
        matched = b === 13 ? 3 : 0;
      } else if (matched === 3) {
        if (b === 10) return pos - 3;
        matched = b === 13 ? 1 : 0;
      }
      pos += 1;
      if (pos > limit) return -1;
    }
  }
  return -1;
}

export function pathToUri(relPath) {
  const clean = String(relPath || "").replace(/^\/workspace\/app\//, "").replace(/^\/+/, "");
  return `file:///workspace/app/${clean}`;
}

export function uriToRelPath(uri) {
  const s = String(uri || "");
  if (!s.startsWith("file:///")) return s;
  const rawPath = s.slice("file://".length);
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    decoded = rawPath;
  }
  if (decoded.startsWith("/workspace/app/")) {
    return decoded.slice("/workspace/app/".length);
  }
  return decoded;
}

export function languageIdFor(relPath) {
  const p = String(relPath || "").toLowerCase();
  if (p.endsWith(".heex")) return "phoenix-heex";
  return "elixir";
}

export function isLspPath(relPath) {
  const p = String(relPath || "").toLowerCase();
  return p.endsWith(".ex") || p.endsWith(".exs") || p.endsWith(".heex");
}

export function posToOffset(doc, pos) {
  const lineNo = Math.max(1, Math.min(doc.lines, (pos?.line ?? 0) + 1));
  const line = doc.line(lineNo);
  return Math.min(line.to, line.from + Math.max(0, pos?.character ?? 0));
}

export function offsetToPos(doc, offset) {
  const clamped = Math.max(0, Math.min(doc.length, offset));
  const line = doc.lineAt(clamped);
  return { line: line.number - 1, character: clamped - line.from };
}

export function formatHoverContent(contents) {
  if (!contents) return "";
  if (typeof contents === "string") return contents;
  if (Array.isArray(contents)) return contents.map(formatHoverContent).filter(Boolean).join("\n\n");
  if (typeof contents === "object") {
    if (typeof contents.language === "string" && typeof contents.value === "string") {
      const lang = contents.language.replace(/[^a-z0-9_+-]/gi, "");
      return `\`\`\`${lang}\n${contents.value}\n\`\`\``;
    }
    if (typeof contents.value === "string") return contents.value;
  }
  return "";
}

export function findWarmupHoverPos(text) {
  const lines = String(text || "").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const m = /\b(?:def|defp|use|alias|import)\s+([A-Za-z_][A-Za-z0-9_.]*)/.exec(line);
    if (m) {
      const col = line.indexOf(m[1], m.index);
      return { line: i, character: Math.max(0, col) };
    }
  }
  for (let i = 0; i < lines.length; i++) {
    const m = /[A-Za-z_][A-Za-z0-9_]*/.exec(lines[i]);
    if (m) return { line: i, character: m.index };
  }
  return { line: 0, character: 0 };
}

export function lspDiagnosticsToCm(doc, lspDiags) {
  return (lspDiags || []).map((d) => {
    const from = posToOffset(doc, d.range?.start);
    const to = Math.max(from, posToOffset(doc, d.range?.end));
    const sev = d.severity === 1 ? "error" : d.severity === 2 ? "warning" : "info";
    return {
      from,
      to: Math.min(doc.length, to === from ? from + 1 : to),
      severity: sev,
      message: d.message || "Diagnostic",
      source: d.source || "Expert",
    };
  });
}

export function extractDefinitionTarget(res) {
  const first = Array.isArray(res) ? res[0] : res;
  if (!first) return null;
  const targetUri = first.targetUri || first.uri;
  const targetRange = first.targetSelectionRange || first.targetRange || first.range;
  if (!targetUri) return null;
  return {
    file: uriToRelPath(targetUri),
    line: (targetRange?.start?.line ?? 0) + 1,
  };
}

export function lspFormattingEditsToChanges(startDoc, edits) {
  return edits
    .map((e) => ({
      from: posToOffset(startDoc, e.range.start),
      to: posToOffset(startDoc, e.range.end),
      insert: e.newText || "",
    }))
    .sort((a, b) => a.from - b.from);
}

export function mapCompletionItems(items, startDoc, startPos) {
  return items.slice(0, 80).map((it) => {
    const textEdit = it.textEdit;
    const applyText = textEdit?.newText ?? it.insertText ?? it.label;
    const editRange = textEdit?.range || textEdit?.replace || textEdit?.insert;
    let apply = applyText;
    if (editRange && editRange.start && editRange.end) {
      const editFrom = posToOffset(startDoc, editRange.start);
      const editTo = posToOffset(startDoc, editRange.end);
      apply = (view, _completion, _defaultFrom, defaultTo) => {
        const doc = view.state.doc;
        const fromOff = Math.max(0, Math.min(doc.length, editFrom));
        const delta = defaultTo - startPos;
        const toOff = Math.max(fromOff, Math.min(doc.length, editTo + delta));
        view.dispatch({
          changes: { from: fromOff, to: toOff, insert: applyText },
          selection: { anchor: fromOff + applyText.length },
        });
      };
    }
    return {
      label: it.label,
      detail: it.detail || "",
      info: formatHoverContent(it.documentation).slice(0, 320),
      type: COMP_KIND_MAP[it.kind] || "text",
      apply,
    };
  });
}

export function createHoverLruCache(maxSize = HOVER_CACHE_MAX) {
  const cache = new Map();
  return {
    get(key) {
      if (!cache.has(key)) return undefined;
      const val = cache.get(key);
      cache.delete(key);
      cache.set(key, val);
      return val;
    },
    set(key, val) {
      if (cache.has(key)) cache.delete(key);
      cache.set(key, val);
      while (cache.size > maxSize) {
        const oldest = cache.keys().next().value;
        cache.delete(oldest);
      }
    },
    invalidate(uri = null) {
      if (!uri) {
        cache.clear();
        return;
      }
      const prefix = `${uri}@`;
      for (const k of Array.from(cache.keys())) {
        if (k.startsWith(prefix)) cache.delete(k);
      }
    },
    clear() {
      cache.clear();
    },
  };
}

export function createLspRpcSession({ getWriter }) {
  let nextReqId = 1;
  const pendingReqs = new Map();

  function sendRaw(obj) {
    const writer = getWriter();
    if (!writer) return;
    writer.write(encodeLspFrame(obj)).catch(() => {});
  }

  function sendNotification(method, params) {
    sendRaw({ jsonrpc: "2.0", method, params });
  }

  function sendRequest(method, params, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      if (!getWriter()) {
        reject(new Error("Expert LSP is not running"));
        return;
      }
      const id = nextReqId++;
      const timer = setTimeout(() => {
        pendingReqs.delete(id);
        reject(new Error(`LSP request ${method} timed out (${timeoutMs}ms)`));
      }, timeoutMs);
      pendingReqs.set(id, { resolve, reject, timer });
      sendRaw({ jsonrpc: "2.0", id, method, params });
    });
  }

  function nextId() {
    return nextReqId++;
  }

  function handleResponse(msg) {
    if (msg.id === undefined || !pendingReqs.has(msg.id)) return false;
    const p = pendingReqs.get(msg.id);
    pendingReqs.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
    else p.resolve(msg.result);
    return true;
  }

  function rejectAll(reason = "Expert LSP stopped") {
    for (const p of pendingReqs.values()) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    pendingReqs.clear();
  }

  return { sendRaw, sendNotification, sendRequest, nextId, handleResponse, rejectAll };
}

export function createLspDocTracker({
  isActive,
  sendNotification,
  invalidateHoverCache,
  getPresetKey,
}) {
  const openDocs = new Map(); // uri -> { version, text, languageId, dirtyTimer }

  function ensureDocOpened(relPath, content) {
    if (!isLspPath(relPath) || !isActive()) return;
    const uri = pathToUri(relPath);
    if (openDocs.has(uri)) return;
    const entry = { version: 1, text: content, languageId: languageIdFor(relPath), dirtyTimer: null };
    openDocs.set(uri, entry);
    sendNotification("textDocument/didOpen", {
      textDocument: { uri, languageId: entry.languageId, version: 1, text: content },
    });
  }

  function flushPendingChange(relPath) {
    const uri = pathToUri(relPath);
    const entry = openDocs.get(uri);
    if (!entry || !entry.dirtyTimer) return;
    clearTimeout(entry.dirtyTimer);
    entry.dirtyTimer = null;
    entry.version += 1;
    invalidateHoverCache(uri);
    sendNotification("textDocument/didChange", {
      textDocument: { uri, version: entry.version },
      contentChanges: [{ text: entry.text }],
    });
  }

  function scheduleDocChange(relPath, nextText) {
    if (!isLspPath(relPath) || !isActive()) return;
    const uri = pathToUri(relPath);
    const entry = openDocs.get(uri);
    if (!entry) {
      ensureDocOpened(relPath, nextText);
      return;
    }
    if (entry.text === nextText) return;
    entry.text = nextText;
    invalidateHoverCache(uri);
    if (entry.dirtyTimer) clearTimeout(entry.dirtyTimer);
    const presetKey = getPresetKey();
    const delay = presetKey === "4c-1g" || presetKey === "1c-1g" ? 350 : 200;
    entry.dirtyTimer = setTimeout(() => {
      entry.dirtyTimer = null;
      entry.version += 1;
      invalidateHoverCache(uri);
      sendNotification("textDocument/didChange", {
        textDocument: { uri, version: entry.version },
        contentChanges: [{ text: entry.text }],
      });
    }, delay);
  }

  function notifyDidSave(relPath, content) {
    if (!isLspPath(relPath) || !isActive()) return;
    const uri = pathToUri(relPath);
    invalidateHoverCache();
    if (!openDocs.has(uri)) {
      ensureDocOpened(relPath, content);
    } else {
      const entry = openDocs.get(uri);
      if (entry.text !== content) {
        entry.text = content;
        if (entry.dirtyTimer) {
          clearTimeout(entry.dirtyTimer);
          entry.dirtyTimer = null;
        }
        entry.version += 1;
        sendNotification("textDocument/didChange", {
          textDocument: { uri, version: entry.version },
          contentChanges: [{ text: content }],
        });
      } else {
        flushPendingChange(relPath);
      }
    }
    sendNotification("textDocument/didSave", { textDocument: { uri } });
  }

  function syncExternalWrites(fileUpdates) {
    if (!isActive() || !Array.isArray(fileUpdates) || fileUpdates.length === 0) return;
    const deduped = new Map();
    for (const item of fileUpdates) {
      if (!item || !isLspPath(item.path)) continue;
      const uri = pathToUri(item.path);
      if (deduped.has(uri)) deduped.delete(uri);
      deduped.set(uri, { relPath: item.path, content: item.content });
    }
    if (deduped.size === 0) return;

    invalidateHoverCache();
    const syntheticOpened = [];
    let lastUri = null;

    for (const [uri, { relPath, content }] of deduped.entries()) {
      lastUri = uri;
      if (openDocs.has(uri)) {
        const entry = openDocs.get(uri);
        if (entry.dirtyTimer) {
          clearTimeout(entry.dirtyTimer);
          entry.dirtyTimer = null;
        }
        entry.text = content;
        entry.version += 1;
        sendNotification("textDocument/didChange", {
          textDocument: { uri, version: entry.version },
          contentChanges: [{ text: content }],
        });
      } else {
        syntheticOpened.push(uri);
        sendNotification("textDocument/didOpen", {
          textDocument: { uri, languageId: languageIdFor(relPath), version: 1, text: content },
        });
      }
    }

    if (lastUri) {
      sendNotification("textDocument/didSave", { textDocument: { uri: lastUri } });
    }
    for (const uri of syntheticOpened) {
      sendNotification("textDocument/didClose", { textDocument: { uri } });
    }
  }

  function clear() {
    for (const entry of openDocs.values()) {
      if (entry.dirtyTimer) clearTimeout(entry.dirtyTimer);
    }
    openDocs.clear();
  }

  return {
    ensureDocOpened,
    flushPendingChange,
    scheduleDocChange,
    notifyDidSave,
    syncExternalWrites,
    clear,
    getFirstOpenDoc: () => openDocs.entries().next().value || null,
    getDocVersion: (uri) => openDocs.get(uri)?.version ?? 0,
  };
}

export async function pumpLspStdout({ reader, isCurrentGen, onMessage, onLog, onExit }) {
  let chunks = [];
  let chunkIdx = 0;
  let headOff = 0;
  let totalLen = 0;
  let pendingLen = null;

  const compactChunks = () => {
    if (chunkIdx >= chunks.length) {
      chunks = [];
      chunkIdx = 0;
    } else if (chunkIdx >= 64 && chunkIdx * 2 >= chunks.length) {
      chunks = chunks.slice(chunkIdx);
      chunkIdx = 0;
    }
  };

  const consumeBytes = (n) => {
    if (n === 0) return new Uint8Array(0);
    const first = chunks[chunkIdx];
    const firstAvail = first.byteLength - headOff;
    if (firstAvail >= n) {
      const view = first.subarray(headOff, headOff + n);
      headOff += n;
      totalLen -= n;
      if (headOff >= first.byteLength) {
        chunkIdx += 1;
        headOff = 0;
        compactChunks();
      }
      return view;
    }
    const out = new Uint8Array(n);
    let off = 0;
    while (off < n) {
      const cur = chunks[chunkIdx];
      const avail = cur.byteLength - headOff;
      const take = Math.min(avail, n - off);
      out.set(cur.subarray(headOff, headOff + take), off);
      off += take;
      headOff += take;
      totalLen -= take;
      if (headOff >= cur.byteLength) {
        chunkIdx += 1;
        headOff = 0;
      }
    }
    compactChunks();
    return out;
  };

  try {
    while (isCurrentGen()) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength) {
        chunks.push(value);
        totalLen += value.byteLength;
        let aborted = false;
        while (true) {
          if (pendingLen === null) {
            const hdrEnd = findHeaderEndInChunks(chunks, chunkIdx, headOff, MAX_LSP_HEADER_BYTES);
            if (hdrEnd === -1) {
              if (totalLen > MAX_LSP_HEADER_BYTES) {
                onLog("[expert] LSP header exceeded 64 KiB; aborting stdout stream");
                aborted = true;
              }
              break;
            }
            if (hdrEnd > MAX_LSP_HEADER_BYTES) {
              onLog("[expert] LSP header exceeded 64 KiB; aborting stdout stream");
              aborted = true;
              break;
            }
            const hdrBytes = consumeBytes(hdrEnd);
            consumeBytes(4);
            const hdrText = utf8Dec.decode(hdrBytes);
            const m = /content-length:\s*(\d+)/i.exec(hdrText);
            if (!m) continue;
            const len = Number(m[1]);
            if (!Number.isSafeInteger(len) || len < 0 || len > MAX_LSP_MESSAGE_BYTES) {
              onLog(`[expert] Invalid LSP Content-Length (${m[1]}); aborting stdout stream`);
              aborted = true;
              break;
            }
            pendingLen = len;
          }
          if (totalLen < pendingLen) break;
          const bodyBytes = consumeBytes(pendingLen);
          pendingLen = null;
          try {
            onMessage(JSON.parse(utf8Dec.decode(bodyBytes)));
          } catch (e) {
            onLog(`[expert] JSON parse error (${e.message})`);
          }
        }
        if (aborted) break;
      }
    }
  } catch (err) {
    if (isCurrentGen()) onLog(`[expert] stdout error (${err.message})`);
  } finally {
    chunks = [];
    chunkIdx = 0;
    headOff = 0;
    totalLen = 0;
    pendingLen = null;
    try { await reader.cancel(); } catch {}
    try { reader.releaseLock(); } catch {}
    onExit();
  }
}

export async function pumpLspStderr({ reader, isCurrentGen, pushLine }) {
  const stderrDec = new TextDecoder();
  let rem = "";
  try {
    while (isCurrentGen()) {
      const { value, done } = await reader.read();
      if (done) {
        rem += stderrDec.decode();
        if (rem) pushLine(rem);
        rem = "";
        break;
      }
      if (value && value.length) {
        rem += stderrDec.decode(value, { stream: true });
        const lines = rem.split("\n");
        rem = lines.pop() || "";
        for (const l of lines) pushLine(l);
      }
    }
  } catch {
  } finally {
    try { await reader.cancel(); } catch {}
    try { reader.releaseLock(); } catch {}
  }
}
