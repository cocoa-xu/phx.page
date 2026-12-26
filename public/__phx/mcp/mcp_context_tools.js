// ============================================================================
// Browser-Tab MCP Editor Context & Live Preview Selection Inspection Tools
// ============================================================================
// Uses synchronous editor snapshots so mid-await typing cannot leak unsaved
// selection text, suppresses buffer_revision on dirty buffers unless Read
// Unsaved Buffers is enabled, and redacts secret/token attributes in Preview.

import { assertJailedMcpWorkspacePath, stripBidiAndControl } from "./mcp_policy.js";
import { computeContentRevision } from "./mcp_diff.js";
import { extractSafePreviewPath, normalizePreviewRouteInput } from "../../preview_nav.js";

const MAX_SELECTION_TEXT_CHARS = 16_384;
const MAX_PREVIEW_ITEMS = 12;
const MAX_PREVIEW_SNIPPET_CHARS = 300;
const SENSITIVE_ATTR_NAME_RE = /(?:csrf|token|secret|password|passwd|auth|api[_-]?key|session|cookie|nonce|bearer)/i;
const SENSITIVE_SNIPPET_ATTR_RE =
  /\b((?:data-|phx-value-)?(?:_?csrf[_-]?token|token|secret|password|passwd|auth|api[_-]?key|session|cookie|nonce|bearer|value))\s*=\s*(?:"[^"]*"|'[^']*')/gi;

function offsetToLineCol(doc, offset) {
  const clamped = Math.max(0, Math.min(doc.length, offset));
  const line = doc.lineAt(clamped);
  return { line: line.number, column: clamped - line.from + 1 };
}

function tryJailPath(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.trim()) return null;
  try {
    return assertJailedMcpWorkspacePath(rawPath);
  } catch {
    return null;
  }
}

function extractSnapshotFromActive(active) {
  // Support both synchronous plain snapshots (production) and legacy mock views (unit tests)
  if (!active.view?.state?.doc) {
    return {
      text: typeof active.text === "string" ? active.text : "",
      savedContent: typeof active.savedContent === "string" ? active.savedContent : null,
      dirty: Boolean(active.dirty),
      cursor: active.cursor || { line: 1, column: 1 },
      selection: active.selection || null,
      visibleRange: active.visibleRange || null,
    };
  }
  const view = active.view;
  const doc = view.state.doc;
  const text = doc.toString();
  const savedContent = typeof active.savedContent === "string" ? active.savedContent : null;
  const dirty = Boolean(active.dirty || (savedContent !== null && text !== savedContent));
  let cursor = { line: 1, column: 1 };
  let selection = null;
  const main = view.state.selection?.main;
  if (main) {
    cursor = offsetToLineCol(doc, main.head);
    if (main.from !== main.to) {
      selection = {
        start: offsetToLineCol(doc, main.from),
        end: offsetToLineCol(doc, main.to),
        rawText: doc.sliceString(main.from, main.to),
      };
    }
  }
  let visibleRange = null;
  const vp = view.viewport;
  if (vp && Number.isFinite(vp.from) && Number.isFinite(vp.to)) {
    const startLine = doc.lineAt(Math.max(0, Math.min(doc.length, vp.from))).number;
    const endLine = doc.lineAt(Math.max(0, Math.min(doc.length, vp.to))).number;
    visibleRange = { start: startLine, end: Math.max(startLine, endLine) };
  } else if (doc.lines > 0) {
    visibleRange = { start: 1, end: doc.lines };
  }
  return { text, savedContent, dirty, cursor, selection, visibleRange };
}

export async function getEditorContext({
  ctx,
  allowUnsavedBuffers = false,
  isUnsavedBuffersAllowed = null,
  readJailedFileRaw = null,
  getActiveEditors = null,
  signal = null,
} = {}) {
  const checkAllowed = () => (typeof isUnsavedBuffersAllowed === "function" ? Boolean(isUnsavedBuffersAllowed()) : Boolean(allowUnsavedBuffers));
  const wb = ctx.state.workbenchInstance;
  const active = wb?.getActiveEditorContext?.() || null;
  if (!active || !active.path) {
    return {
      active_file: null,
      redacted: false,
      cursor: null,
      selection: null,
      visible_range: null,
      dirty: false,
      disk_revision: null,
      buffer_revision: null,
      revision: null,
      read_unsaved_buffers_enabled: checkAllowed(),
    };
  }

  const cleanRel = tryJailPath(active.path);
  if (!cleanRel) {
    return {
      active_file: null,
      redacted: true,
      reason: "Active file is restricted from MCP access",
      cursor: null,
      selection: null,
      visible_range: null,
      dirty: false,
      disk_revision: null,
      buffer_revision: null,
      revision: null,
      read_unsaved_buffers_enabled: checkAllowed(),
    };
  }

  // Snapshot synchronously BEFORE any await so mid-call keystrokes cannot race selection redaction
  const snap = extractSnapshotFromActive(active);
  const realBufferRevision = await computeContentRevision(snap.text);

  let diskRevision = null;
  if (typeof readJailedFileRaw === "function") {
    try {
      const live = await readJailedFileRaw(cleanRel, { signal });
      diskRevision = await computeContentRevision(live.content);
    } catch (err) {
      if (signal?.aborted) throw err;
      const msg = String(err?.message || "");
      // Fail closed on symlink/hardlink/size/root security rejections (do not leak selection via fallback)
      if (/blocked|exceeds|root error|resolution failed/i.test(msg)) {
        return {
          active_file: null,
          redacted: true,
          reason: "Active file is restricted from MCP access",
          cursor: null,
          selection: null,
          visible_range: null,
          dirty: false,
          disk_revision: null,
          buffer_revision: null,
          revision: null,
          read_unsaved_buffers_enabled: checkAllowed(),
        };
      }
    }
  }
  if (!diskRevision && typeof snap.savedContent === "string") {
    diskRevision = await computeContentRevision(snap.savedContent);
  }
  if (!diskRevision && !snap.dirty) {
    diskRevision = realBufferRevision;
  }

  // Re-check live permission AFTER awaits so mid-flight trust downgrade / uncheck takes effect immediately
  const allowedNow = checkAllowed();
  const divergesFromDisk = snap.dirty || diskRevision === null || realBufferRevision !== diskRevision;
  const mustRedactUnsaved = divergesFromDisk && !allowedNow;

  let selection = null;
  if (snap.selection) {
    if (mustRedactUnsaved) {
      selection = {
        start: snap.selection.start,
        end: snap.selection.end,
        text: null,
        redacted: true,
      };
    } else {
      const rawSel = String(snap.selection.rawText ?? "");
      const truncated = rawSel.length > MAX_SELECTION_TEXT_CHARS;
      selection = {
        start: snap.selection.start,
        end: snap.selection.end,
        text: truncated ? rawSel.slice(0, MAX_SELECTION_TEXT_CHARS) : rawSel,
        redacted: false,
        ...(truncated ? { truncated: true } : {}),
      };
    }
  }

  const activeEditors = typeof getActiveEditors === "function" ? getActiveEditors(cleanRel) : [];
  return {
    active_file: cleanRel,
    redacted: false,
    cursor: snap.cursor,
    selection,
    visible_range: snap.visibleRange,
    dirty: snap.dirty,
    disk_revision: diskRevision,
    buffer_revision: mustRedactUnsaved ? null : realBufferRevision,
    ...(mustRedactUnsaved ? { buffer_revision_redacted: true } : {}),
    revision: diskRevision,
    read_unsaved_buffers_enabled: allowedNow,
    ...(activeEditors.length > 0 ? { active_editors: activeEditors } : {}),
  };
}

export async function listOpenEditorFiles({ ctx, allowUnsavedBuffers = false, isUnsavedBuffersAllowed = null } = {}) {
  const wb = ctx.state.workbenchInstance;
  const rawDocs = wb?.getOpenTabDocs?.() ?? wb?.getOpenDocs?.() ?? [];
  const activeRaw = wb?.getActiveFile?.() || null;
  const activeClean = tryJailPath(activeRaw);
  const checkAllowed = () => (typeof isUnsavedBuffersAllowed === "function" ? Boolean(isUnsavedBuffersAllowed()) : Boolean(allowUnsavedBuffers));

  const files = [];
  let redactedCount = 0;

  for (const item of rawDocs) {
    const cleanRel = tryJailPath(item?.path);
    if (!cleanRel) {
      redactedCount += 1;
      continue;
    }
    const dirty = Boolean(item?.dirty);
    const hideBufferHash = dirty && !checkAllowed();
    const bufferRevision = hideBufferHash ? null : await computeContentRevision(item?.content ?? "");
    files.push({
      path: cleanRel,
      active: cleanRel === activeClean,
      dirty,
      buffer_revision: bufferRevision,
    });
  }

  return {
    active_file: activeClean,
    files,
    ...(redactedCount > 0 ? { redacted_count: redactedCount } : {}),
  };
}

function sanitizePreviewSource(src) {
  if (!src || typeof src !== "object") return null;
  const cleanFile = tryJailPath(src.file);
  if (!cleanFile) return null;
  const line = Number.isInteger(src.line) && src.line > 0 ? src.line : null;
  return { file: cleanFile, line };
}

function sanitizePhxAttrs(rawAttrs, elementTag) {
  if (!rawAttrs || typeof rawAttrs !== "object") return {};
  const isSensitiveInput = elementTag === "input" || elementTag === "textarea";
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(rawAttrs)) {
    if (count >= 16) break;
    const cleanKey = stripBidiAndControl(k, 48);
    if (!cleanKey) continue;
    if (SENSITIVE_ATTR_NAME_RE.test(cleanKey) || (isSensitiveInput && cleanKey.toLowerCase() === "value")) {
      out[cleanKey] = "[redacted]";
    } else {
      out[cleanKey] = stripBidiAndControl(String(v ?? ""), 120);
    }
    count += 1;
  }
  return out;
}

function sanitizeHtmlSnippet(rawSnippet) {
  const redacted = String(rawSnippet || "").replace(SENSITIVE_SNIPPET_ATTR_RE, '$1="[redacted]"');
  return stripBidiAndControl(redacted, MAX_PREVIEW_SNIPPET_CHARS);
}

function toPathnameOnly(rawRoute) {
  const norm = normalizePreviewRouteInput(rawRoute);
  if (!norm.ok) return null;
  try {
    const parsed = new URL(norm.path, "http://localhost:4000");
    const clean = stripBidiAndControl(parsed.pathname || "/", 200);
    return clean.startsWith("/") ? clean : "/";
  } catch {
    return null;
  }
}

function resolvePreviewCurrentPath(ctx) {
  if (!ctx || typeof ctx !== "object") return null;
  const expectedOrigin = ctx.win?.location?.origin || "";
  try {
    const frame = typeof ctx.$ === "function" ? ctx.$("preview-frame") : ctx.state?.previewFrame || null;
    const loc = frame?.contentWindow?.location;
    if (loc) {
      const safePath = extractSafePreviewPath(loc, expectedOrigin);
      if (safePath) return toPathnameOnly(safePath);
    }
  } catch {}
  try {
    const fromNav = ctx.actions?.getPreviewCurrentPath?.();
    if (typeof fromNav === "string" && fromNav.trim()) {
      return toPathnameOnly(fromNav);
    }
  } catch {}
  return null;
}

export function getPreviewSelection({ ctx } = {}) {
  const annotator = ctx.state.annotatorInstance;
  const payload = annotator?.getPayload?.() || null;
  const rawItems = Array.isArray(payload?.items) ? payload.items : [];
  const capped = rawItems.slice(0, MAX_PREVIEW_ITEMS);

  const items = capped.map((entry) => {
    const info = entry?.info || {};
    const element = stripBidiAndControl(String(info.tag || ""), 32).toLowerCase();
    const src = info.source || null;
    const safeSource = sanitizePreviewSource(src);
    const safeCaller = sanitizePreviewSource(src?.caller);
    return {
      id: entry?.id ?? null,
      element,
      id_attr: stripBidiAndControl(String(info.id || ""), 80),
      classes: stripBidiAndControl(String(info.classes || ""), 180),
      text: stripBidiAndControl(String(info.text || ""), 140),
      phx_attrs: sanitizePhxAttrs(info.phxAttrs, element),
      component: safeSource && src?.component ? stripBidiAndControl(String(src.component), 120) : null,
      source: safeSource,
      caller: safeCaller,
      html_snippet: sanitizeHtmlSnippet(info.htmlSnippet),
    };
  });

  return {
    current_path: resolvePreviewCurrentPath(ctx),
    count: items.length,
    ...(rawItems.length > MAX_PREVIEW_ITEMS ? { truncated: true, total_count: rawItems.length } : {}),
    mode: annotator?.getMode?.() || "interact",
    items,
  };
}
