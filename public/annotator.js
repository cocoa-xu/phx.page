// ============================================================================
// Live Preview Element Picker + Floating Source Popover + Freehand Annotator
//
// Features:
//   - Exact Phoenix LiveView 1.2 HEEx comment stack parser:
//       <!-- <Module.func> lib/...:line (app) -->
//       <!-- @caller lib/...:line (app) -->
//       data-phx-loc="42"
//     resolves ANY clicked element to exact { file, line, component, caller }.
//   - Floating interactive chips (#1 x) directly over picked elements so users
//     can deselect individual elements or jump to source right on the preview.
//   - Floating action popover next to picked elements with Jump to Code,
//     Jump to Caller, Ask AI, and Deselect.
//   - Double-click in Pick Element mode jumps immediately to exact file & line.
// ============================================================================

const SAFE_SOURCE_PATH_RE = /^[A-Za-z0-9_./@-]+$/;
const OPEN_COMP_RE = /^<([A-Za-z0-9_.:]+)>\s+([A-Za-z0-9_./@-]+):(\d+)(?:\s+\([^)]+\))?$/;
const CLOSE_COMP_RE = /^<\/([A-Za-z0-9_.:]+)>$/;
const CALLER_RE = /^@caller\s+([A-Za-z0-9_./@-]+):(\d+)(?:\s+\([^)]+\))?$/;

function isSafeSourcePath(file) {
  return (
    typeof file === "string" &&
    file.length > 0 &&
    SAFE_SOURCE_PATH_RE.test(file) &&
    !file.split("/").includes("..")
  );
}

function serializeElementSnippet(el, maxLen = 420) {
  const tag = el.tagName.toLowerCase();
  let out = `<${tag}`;
  for (const attr of Array.from(el.attributes || [])) {
    out += ` ${attr.name}="${String(attr.value).replace(/"/g, "&quot;")}"`;
    if (out.length >= maxLen) return out.slice(0, maxLen);
  }
  const inner = (el.textContent || "").replace(/\s+/g, " ").trim();
  if (!inner) return `${out}></${tag}>`.slice(0, maxLen);
  return `${out}>${inner}</${tag}>`.slice(0, maxLen);
}

function resolveHeexSource(doc, targetEl) {
  const stack = [];
  let pendingCaller = null;

  try {
    const walker = doc.createTreeWalker(
      doc.documentElement,
      NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_COMMENT
    );
    let node;
    while ((node = walker.nextNode())) {
      if (node === targetEl) break;
      if (node.nodeType === Node.COMMENT_NODE) {
        const txt = (node.nodeValue || "").trim();
        let m = CALLER_RE.exec(txt);
        if (m) {
          pendingCaller = isSafeSourcePath(m[1]) ? { file: m[1], line: Number(m[2]) } : null;
          continue;
        }
        m = OPEN_COMP_RE.exec(txt);
        if (m) {
          if (isSafeSourcePath(m[2])) {
            stack.push({
              component: m[1],
              file: m[2],
              startLine: Number(m[3]),
              caller: pendingCaller,
            });
          }
          pendingCaller = null;
          continue;
        }
        m = CLOSE_COMP_RE.exec(txt);
        if (m) {
          for (let i = stack.length - 1; i >= 0; i--) {
            if (stack[i].component === m[1]) {
              stack.splice(i, 1);
              break;
            }
          }
          pendingCaller = null;
        }
      }
    }
  } catch {}

  let phxLoc = null;
  let cur = targetEl;
  while (cur && cur.nodeType === Node.ELEMENT_NODE) {
    const raw = cur.getAttribute("data-phx-loc");
    if (raw && /^\d+$/.test(raw)) {
      phxLoc = Number(raw);
      break;
    }
    cur = cur.parentElement;
  }

  const top = stack[stack.length - 1] || null;
  if (!top) {
    return phxLoc ? { component: "", file: "", line: phxLoc, caller: null } : null;
  }

  return {
    component: top.component,
    file: top.file,
    line: phxLoc || top.startLine,
    caller: top.caller || null,
  };
}

function describeElement(doc, el) {
  if (!el || el.nodeType !== Node.ELEMENT_NODE) return null;
  const tag = el.tagName.toLowerCase();
  if (tag === "html" || tag === "body") return null;
  const rect = el.getBoundingClientRect();
  const cls = typeof el.className === "string" ? el.className.trim() : "";
  const text = (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 140);
  const phxAttrs = {};
  for (const attr of Array.from(el.attributes || [])) {
    if (attr.name.startsWith("phx-") || attr.name === "id" || attr.name === "name" || attr.name === "data-phx-loc") {
      phxAttrs[attr.name] = attr.value;
    }
  }
  const source = resolveHeexSource(doc, el);
  const heexCallers = [];
  if (source?.file) heexCallers.push(`${source.file}:${source.line}`);
  if (source?.caller?.file) heexCallers.push(`caller ${source.caller.file}:${source.caller.line}`);

  return {
    tag,
    id: el.id || "",
    classes: cls.slice(0, 240),
    text,
    phxAttrs,
    source,
    heexCallers,
    rect: {
      x: Math.round(rect.x),
      y: Math.round(rect.y),
      w: Math.round(rect.width),
      h: Math.round(rect.height),
    },
    htmlSnippet: serializeElementSnippet(el, 420),
  };
}

export function createPreviewAnnotator({
  iframe,
  canvas,
  overlayLayer,
  hoverBox,
  hoverTip,
  onChange = () => {},
  onJumpToSource = () => {},
  onAskAi = () => {},
}) {
  let mode = "interact"; // "interact" | "pick" | "draw"
  let drawing = false;
  let activePointerId = null;
  let currentStroke = null; // { id, points: Array<{x, y}> }
  let nextStrokeId = 1;
  let strokes = [];
  let nextPickId = 1;
  // Array<{ id, el, info }>
  let picked = [];
  let focusedPickId = null; // explicitly pinned via click on #N
  let openHoverId = null;   // currently hover-expanded chip id
  let closeHoverTimer = null;
  const chipElsById = new Map();

  // Memoize last hovered element's resolved HEEx source to avoid redundant TreeWalker scans
  let lastHoverEl = null;
  let lastHoverDoc = null;
  let lastHoverSrc = null;

  function resolveHeexSourceCached(doc, el) {
    if (el === lastHoverEl && doc === lastHoverDoc) {
      return lastHoverSrc;
    }
    const src = resolveHeexSource(doc, el);
    lastHoverEl = el;
    lastHoverDoc = doc;
    lastHoverSrc = src;
    return src;
  }

  function resetHoverSourceCache() {
    lastHoverEl = null;
    lastHoverDoc = null;
    lastHoverSrc = null;
  }

  function jumpToSourceSafe(file, line) {
    if (!isSafeSourcePath(file)) return;
    const lineNum = Number(line);
    if (!Number.isInteger(lineNum) || lineNum < 1) return;
    onJumpToSource({ file, line: lineNum });
  }

  // Stroke hover-delete state (anchored near cursor with safe-zone margin + grace delay)
  let hoveredStrokeId = null;
  let strokeDelPos = null; // { x, y } in overlay-local coordinates
  let strokeDelEl = null;
  let closeStrokeTimer = null;

  // Modifier tracking for Pick mode instant jump (Cmd/Ctrl = source, Alt = caller)
  let lastPickHoverPt = null;
  let modJumpMode = null; // null | "source" | "caller"
  const isMac = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || "");
  const MOD_CMD = isMac ? "Cmd" : "Ctrl";
  const MOD_OPT = isMac ? "Opt" : "Alt";

  const SAFE_MARGIN_X = 16;
  const SAFE_MARGIN_Y = 14;
  const STROKE_SAFE_MARGIN = 18;
  const CLOSE_DELAY_MS = 280;

  function clearCloseTimer() {
    if (closeHoverTimer) {
      clearTimeout(closeHoverTimer);
      closeHoverTimer = null;
    }
  }

  function clearStrokeCloseTimer() {
    if (closeStrokeTimer) {
      clearTimeout(closeStrokeTimer);
      closeStrokeTimer = null;
    }
  }

  function distToSegmentSq(px, py, ax, ay, bx, by) {
    const dx = bx - ax;
    const dy = by - ay;
    const lenSq = dx * dx + dy * dy;
    if (lenSq === 0) return (px - ax) ** 2 + (py - ay) ** 2;
    let t = ((px - ax) * dx + (py - ay) * dy) / lenSq;
    if (t < 0) t = 0;
    else if (t > 1) t = 1;
    const cx = ax + t * dx;
    const cy = ay + t * dy;
    return (px - cx) ** 2 + (py - cy) ** 2;
  }

  function hitTestStroke(localX, localY, threshold = 12) {
    const maxSq = threshold * threshold;
    let best = null;
    let bestSq = maxSq;
    for (let i = strokes.length - 1; i >= 0; i--) {
      const s = strokes[i];
      const pts = s.points;
      if (!pts || pts.length < 2) continue;
      for (let j = 1; j < pts.length; j++) {
        const dSq = distToSegmentSq(localX, localY, pts[j - 1].x, pts[j - 1].y, pts[j].x, pts[j].y);
        if (dSq <= bestSq) {
          bestSq = dSq;
          best = s;
        }
      }
    }
    return best;
  }

  function mountStrokeDelChip() {
    if (strokeDelEl && strokeDelEl.isConnected) strokeDelEl.remove();
    strokeDelEl = null;
    if (hoveredStrokeId == null || !strokeDelPos) return;
    const targetId = hoveredStrokeId;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "stroke-del-chip";
    btn.title = "Delete this stroke";
    btn.textContent = "×";
    const stageW = overlayLayer.clientWidth || 600;
    const stageH = overlayLayer.clientHeight || 400;
    btn.style.left = `${Math.max(4, Math.min(stageW - 28, Math.round(strokeDelPos.x)))}px`;
    btn.style.top = `${Math.max(4, Math.min(stageH - 28, Math.round(strokeDelPos.y)))}px`;
    btn.addEventListener("pointerenter", () => clearStrokeCloseTimer());
    btn.addEventListener("pointerdown", (ev) => ev.stopPropagation());
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      removeStrokeById(targetId);
    });
    overlayLayer.appendChild(btn);
    strokeDelEl = btn;
  }

  function hideStrokeHoverNow() {
    clearStrokeCloseTimer();
    if (hoveredStrokeId != null) {
      hoveredStrokeId = null;
      strokeDelPos = null;
      if (strokeDelEl && strokeDelEl.isConnected) strokeDelEl.remove();
      strokeDelEl = null;
      redrawCanvas();
    }
  }

  function scheduleHideStrokeHover(id) {
    clearStrokeCloseTimer();
    closeStrokeTimer = setTimeout(() => {
      closeStrokeTimer = null;
      if (hoveredStrokeId === id) hideStrokeHoverNow();
    }, CLOSE_DELAY_MS);
  }

  function removeStrokeById(id) {
    const idx = strokes.findIndex((s) => s.id === id);
    if (idx === -1) return;
    strokes.splice(idx, 1);
    if (hoveredStrokeId === id) hideStrokeHoverNow();
    else redrawCanvas();
    emitChange();
  }

  function updateStrokeHover(viewportX, viewportY) {
    if (drawing || strokes.length === 0) {
      if (hoveredStrokeId != null) hideStrokeHoverNow();
      return;
    }
    const cRect = canvas.getBoundingClientRect();
    const lx = viewportX - cRect.left;
    const ly = viewportY - cRect.top;
    const insideStage = lx >= -8 && ly >= -8 && lx <= cRect.width + 8 && ly <= cRect.height + 8;

    // If a delete chip is already open, keep it anchored while cursor is inside its safe zone
    if (hoveredStrokeId != null && strokeDelEl && strokeDelEl.isConnected) {
      const br = strokeDelEl.getBoundingClientRect();
      const nearBtn =
        viewportX >= br.left - STROKE_SAFE_MARGIN &&
        viewportX <= br.right + STROKE_SAFE_MARGIN &&
        viewportY >= br.top - STROKE_SAFE_MARGIN &&
        viewportY <= br.bottom + STROKE_SAFE_MARGIN;
      if (nearBtn) {
        clearStrokeCloseTimer();
        return;
      }
    }

    if (!insideStage) {
      if (hoveredStrokeId != null && !closeStrokeTimer) scheduleHideStrokeHover(hoveredStrokeId);
      return;
    }

    const hit = hitTestStroke(lx, ly, 12);
    if (hit) {
      clearStrokeCloseTimer();
      if (hoveredStrokeId !== hit.id) {
        hoveredStrokeId = hit.id;
        // Anchor right beside the cursor point on first touch so it never runs away
        strokeDelPos = { x: lx + 10, y: ly - 12 };
        redrawCanvas();
        mountStrokeDelChip();
      }
    } else if (hoveredStrokeId != null && !closeStrokeTimer) {
      scheduleHideStrokeHover(hoveredStrokeId);
    }
  }

  function positionChipElement(chip, r) {
    if (!chip || !r) return;
    chip.style.right = "";
    chip.style.left = "0px";
    const stageW = overlayLayer.clientWidth || 600;
    const stageH = overlayLayer.clientHeight || 400;
    const isOpen = chip.classList.contains("open");
    const chipW = chip.offsetWidth || (isOpen ? 260 : 32);
    const chipH = chip.offsetHeight || 24;
    const leftPx = Math.max(4, Math.min(Math.max(4, stageW - chipW - 4), r.x));
    const aboveTop = r.y - chipH - 4;
    const belowTop = r.y + r.h + 4;
    const maxTop = Math.max(4, stageH - chipH - 4);
    const topPx =
      aboveTop >= 4
        ? Math.min(maxTop, aboveTop)
        : Math.max(4, Math.min(maxTop, belowTop));
    chip.style.right = "";
    chip.style.left = `${Math.round(leftPx)}px`;
    chip.style.top = `${Math.round(topPx)}px`;
  }

  function applyChipOpenClasses() {
    for (const [id, chipEl] of chipElsById.entries()) {
      const isPinned = id === focusedPickId;
      const isOpen = id === openHoverId || isPinned;
      chipEl.classList.toggle("open", isOpen);
      chipEl.classList.toggle("pinned", isPinned);
      if (chipEl._boxEl) {
        chipEl._boxEl.classList.toggle("focused", isPinned);
      }
      if (chipEl._targetRect) {
        positionChipElement(chipEl, chipEl._targetRect);
      }
    }
  }

  function dismissAllChipOverlays() {
    clearCloseTimer();
    if (focusedPickId !== null || openHoverId !== null) {
      focusedPickId = null;
      openHoverId = null;
      applyChipOpenClasses();
    }
  }

  function openChipHover(id) {
    clearCloseTimer();
    if (openHoverId !== id) {
      openHoverId = id;
      applyChipOpenClasses();
    }
  }

  function scheduleCloseChipHover(id) {
    if (focusedPickId === id) return;
    clearCloseTimer();
    closeHoverTimer = setTimeout(() => {
      closeHoverTimer = null;
      if (openHoverId === id && focusedPickId !== id) {
        openHoverId = null;
        applyChipOpenClasses();
      }
    }, CLOSE_DELAY_MS);
  }

  function checkSafeZone(viewportX, viewportY) {
    if (openHoverId == null || openHoverId === focusedPickId) return false;
    const chipEl = chipElsById.get(openHoverId);
    if (!chipEl || !chipEl.isConnected) {
      openHoverId = null;
      return false;
    }
    const r = chipEl.getBoundingClientRect();
    const insideSafe =
      viewportX >= r.left - SAFE_MARGIN_X &&
      viewportX <= r.right + SAFE_MARGIN_X &&
      viewportY >= r.top - SAFE_MARGIN_Y &&
      viewportY <= r.bottom + SAFE_MARGIN_Y;
    if (insideSafe) {
      clearCloseTimer();
    } else if (!closeHoverTimer) {
      scheduleCloseChipHover(openHoverId);
    }
    return insideSafe;
  }

  const onWindowPointerMove = (ev) => {
    if (openHoverId != null) checkSafeZone(ev.clientX, ev.clientY);
    if (strokes.length > 0 && !drawing) updateStrokeHover(ev.clientX, ev.clientY);
  };
  const onDocMouseLeave = () => {
    if (openHoverId != null && openHoverId !== focusedPickId) {
      scheduleCloseChipHover(openHoverId);
    }
    if (hoveredStrokeId != null) {
      scheduleHideStrokeHover(hoveredStrokeId);
    }
  };
  const onDocPointerDown = (ev) => {
    if (focusedPickId === null && openHoverId === null) return;
    if (ev.target === canvas || ev.target?.closest?.(".picked-chip")) return;
    dismissAllChipOverlays();
  };
  window.addEventListener("pointermove", onWindowPointerMove, { passive: true });
  document.addEventListener("mouseleave", onDocMouseLeave);
  document.addEventListener("pointerdown", onDocPointerDown);

  function updatePickHoverVisual() {
    if (mode !== "pick" || !lastPickHoverPt || !iframe.contentDocument) return;
    const el = hitTestElement(lastPickHoverPt.x, lastPickHoverPt.y);
    if (!el) {
      resetHoverSourceCache();
      hoverBox.style.display = "none";
      hoverTip.style.display = "none";
      return;
    }
    const r = el.getBoundingClientRect();
    hoverBox.style.display = "block";
    hoverBox.style.left = `${r.x}px`;
    hoverBox.style.top = `${r.y}px`;
    hoverBox.style.width = `${r.width}px`;
    hoverBox.style.height = `${r.height}px`;
    hoverBox.classList.toggle("jump-mode", modJumpMode !== null);

    const src = resolveHeexSourceCached(iframe.contentDocument, el);
    const locStr = src?.file ? `${src.file.split("/").pop()}:${src.line}` : "";
    const callerStr =
      src?.caller?.file &&
      (src.caller.file !== src.file || src.caller.line !== src.line)
        ? `${src.caller.file.split("/").pop()}:${src.caller.line}`
        : "";
    const isCallerJump = modJumpMode === "caller" && Boolean(callerStr);
    const isSourceJump =
      (modJumpMode === "source" || (modJumpMode === "caller" && !callerStr)) && Boolean(locStr);
    const isJumpActive = isCallerJump || isSourceJump;

    hoverBox.classList.toggle("jump-mode", isJumpActive);
    hoverTip.classList.toggle("jump-mode", isJumpActive);
    hoverTip.classList.toggle("caller-mode", isCallerJump);

    if (isCallerJump) {
      const tagSpan = document.createElement("span");
      tagSpan.className = "ht-tag ht-tag-caller";
      tagSpan.textContent = "Caller";
      const locSpan = document.createElement("span");
      locSpan.className = "ht-loc";
      locSpan.textContent = callerStr;
      hoverTip.replaceChildren(tagSpan, locSpan);
      hoverTip.style.display = "inline-flex";
    } else if (isSourceJump) {
      const tagSpan = document.createElement("span");
      tagSpan.className = "ht-tag ht-tag-source";
      tagSpan.textContent = "Source";
      const locSpan = document.createElement("span");
      locSpan.className = "ht-loc";
      locSpan.textContent = locStr;
      hoverTip.replaceChildren(tagSpan, locSpan);
      hoverTip.style.display = "inline-flex";
    } else if (locStr) {
      const locSpan = document.createElement("span");
      locSpan.className = "ht-loc";
      locSpan.textContent = locStr;
      const hintSpan = document.createElement("span");
      hintSpan.className = "ht-hint";
      hintSpan.textContent = callerStr
        ? `${MOD_CMD} Click open source, ${MOD_OPT} Click open caller`
        : `${MOD_CMD} Click open source`;
      hoverTip.replaceChildren(locSpan, hintSpan);
      hoverTip.style.display = "flex";
    } else {
      const locSpan = document.createElement("span");
      locSpan.className = "ht-loc";
      locSpan.textContent = `<${el.tagName.toLowerCase()}>`;
      hoverTip.replaceChildren(locSpan);
      hoverTip.style.display = "inline-flex";
    }

    hoverTip.style.right = "";
    hoverTip.style.left = "0px";
    const stageW = overlayLayer.clientWidth || 600;
    const stageH = overlayLayer.clientHeight || 400;
    const tipW = hoverTip.offsetWidth || 210;
    const tipH = hoverTip.offsetHeight || 24;
    const leftPx = Math.max(4, Math.min(Math.max(4, stageW - tipW - 4), r.x));
    const aboveTop = r.y - tipH - 6;
    const belowTop = r.y + r.height + 6;
    const topPx =
      aboveTop >= 4
        ? aboveTop
        : Math.min(Math.max(4, stageH - tipH - 4), belowTop);
    hoverTip.style.left = `${Math.round(leftPx)}px`;
    hoverTip.style.top = `${Math.round(topPx)}px`;
  }

  function syncModifierFromEvent(ev) {
    const next = ev.metaKey || ev.ctrlKey ? "source" : ev.altKey ? "caller" : null;
    if (next !== modJumpMode) {
      modJumpMode = next;
      if (mode === "pick") {
        canvas.style.cursor = modJumpMode ? "pointer" : "crosshair";
        updatePickHoverVisual();
      }
    }
  }

  const onWindowKeyDown = (ev) => {
    syncModifierFromEvent(ev);
    if (
      ev.key === "Escape" &&
      (focusedPickId !== null || openHoverId !== null || hoveredStrokeId !== null)
    ) {
      dismissAllChipOverlays();
      hideStrokeHoverNow();
      hoverBox.style.display = "none";
      hoverTip.style.display = "none";
      return;
    }
    // Cmd+Z / Ctrl+Z undoes last stroke when in Draw mode and not typing in an editor/input
    if ((ev.metaKey || ev.ctrlKey) && !ev.shiftKey && ev.key.toLowerCase() === "z") {
      const ae = document.activeElement;
      const inEditable =
        ae && (ae.tagName === "INPUT" || ae.tagName === "TEXTAREA" || ae.isContentEditable || ae.closest?.(".cm-editor"));
      if (!inEditable && mode === "draw" && strokes.length > 0) {
        ev.preventDefault();
        const popped = strokes.pop();
        if (popped && hoveredStrokeId === popped.id) hideStrokeHoverNow();
        else redrawCanvas();
        emitChange();
      }
    }
  };
  const onWindowKeyUp = (ev) => syncModifierFromEvent(ev);
  const onWindowBlur = () => {
    modJumpMode = null;
    lastPickHoverPt = null;
    resetHoverSourceCache();
    if (mode === "pick") {
      canvas.style.cursor = "crosshair";
    }
    if (openHoverId !== null && openHoverId !== focusedPickId) {
      clearCloseTimer();
      openHoverId = null;
      applyChipOpenClasses();
    }
    hideStrokeHoverNow();
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
  };
  window.addEventListener("keydown", onWindowKeyDown);
  window.addEventListener("keyup", onWindowKeyUp);
  window.addEventListener("blur", onWindowBlur);

  function syncCanvasSize() {
    const rect = iframe.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    const w = Math.max(1, Math.round(rect.width));
    const h = Math.max(1, Math.round(rect.height));
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      redrawCanvas();
      renderOverlay();
    }
  }

  function pruneDisconnectedPicks() {
    let doc = null;
    try {
      doc = iframe.contentDocument || null;
    } catch {}
    const before = picked.length;
    picked = picked.filter(
      (item) => item.el && item.el.isConnected && (!doc || item.el.ownerDocument === doc)
    );
    if (picked.length !== before) {
      if (focusedPickId != null && !picked.some((p) => p.id === focusedPickId)) {
        focusedPickId = null;
      }
      if (openHoverId != null && !picked.some((p) => p.id === openHoverId)) {
        clearCloseTimer();
        openHoverId = null;
      }
      return true;
    }
    return false;
  }

  function refreshRects() {
    const pruned = pruneDisconnectedPicks();
    for (const item of picked) {
      try {
        if (item.el && item.el.isConnected) {
          const r = item.el.getBoundingClientRect();
          item.info.rect = {
            x: Math.round(r.x),
            y: Math.round(r.y),
            w: Math.round(r.width),
            h: Math.round(r.height),
          };
        }
      } catch {}
    }
    return pruned;
  }

  function redrawCanvas() {
    const ctx = canvas.getContext("2d");
    const dpr = window.devicePixelRatio || 1;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    ctx.lineCap = "round";
    ctx.lineJoin = "round";
    for (const s of strokes) {
      const pts = s.points;
      if (!pts || pts.length < 2) continue;
      const isHot = s.id === hoveredStrokeId;
      if (isHot) {
        ctx.save();
        ctx.strokeStyle = "rgba(251, 113, 133, 0.35)";
        ctx.lineWidth = 9;
        ctx.beginPath();
        ctx.moveTo(pts[0].x, pts[0].y);
        for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i].x, pts[i].y);
        ctx.stroke();
        ctx.restore();
      }
      ctx.strokeStyle = isHot ? "#fb7185" : "#f43f5e";
      ctx.lineWidth = isHot ? 4 : 3;
      ctx.beginPath();
      ctx.moveTo(pts[0].x, pts[0].y);
      for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i].x, pts[i].y);
      ctx.stroke();
    }
  }

  function renderOverlay() {
    refreshRects();
    overlayLayer.replaceChildren();
    chipElsById.clear();

    picked.forEach((item, idx) => {
      const r = item.info.rect;
      const isPinned = item.id === focusedPickId;
      const isOpen = isPinned || item.id === openHoverId;

      // Bounding outline (click-through)
      const box = document.createElement("div");
      box.className = `picked-box${isPinned ? " focused" : ""}`;
      box.style.left = `${r.x}px`;
      box.style.top = `${r.y}px`;
      box.style.width = `${r.w}px`;
      box.style.height = `${r.h}px`;
      overlayLayer.appendChild(box);

      // Compact single-line chip: rests as ultra-small "#1", unfolds inline with a forgiving safe hover zone
      const chip = document.createElement("div");
      chip.className = `picked-chip${isOpen ? " open" : ""}${isPinned ? " pinned" : ""}`;
      chip._targetRect = r;
      chip._boxEl = box;

      const src = item.info.source;
      const shortFile = src?.file ? src.file.split("/").pop() : "";
      const label = shortFile ? `${shortFile}:${src.line}` : `<${item.info.tag}>`;
      const hasCaller = Boolean(
        src?.caller?.file &&
          (src.caller.file !== src.file || src.caller.line !== src.line)
      );
      const callerTitle = hasCaller
        ? `Open caller ${src.caller.file}:${src.caller.line}`
        : "";

      const numBtn = document.createElement("button");
      numBtn.className = "picked-chip-num";
      numBtn.type = "button";
      numBtn.title = `${label} (click to pin/unpin, double-click to jump)`;
      numBtn.textContent = `#${idx + 1}`;

      const extra = document.createElement("div");
      extra.className = "picked-chip-extra";

      const locBtn = document.createElement("button");
      locBtn.className = "picked-chip-loc";
      locBtn.type = "button";
      locBtn.title = src?.file ? `Jump to ${src.file}:${src.line}` : label;
      locBtn.textContent = label;
      extra.appendChild(locBtn);

      let jumpBtn = null;
      if (src?.file) {
        jumpBtn = document.createElement("button");
        jumpBtn.className = "picked-chip-act";
        jumpBtn.dataset.act = "jump";
        jumpBtn.type = "button";
        jumpBtn.title = `Open source (${src.file}:${src.line})`;
        jumpBtn.textContent = "Source";
        extra.appendChild(jumpBtn);
      }

      let callerBtn = null;
      if (hasCaller) {
        callerBtn = document.createElement("button");
        callerBtn.className = "picked-chip-act";
        callerBtn.dataset.act = "caller";
        callerBtn.type = "button";
        callerBtn.title = callerTitle;
        callerBtn.textContent = "Caller";
        extra.appendChild(callerBtn);
      }

      const askBtn = document.createElement("button");
      askBtn.className = "picked-chip-act ask";
      askBtn.dataset.act = "ask";
      askBtn.type = "button";
      askBtn.title = `Ask AI about #${idx + 1}`;
      askBtn.textContent = "Ask AI";
      extra.appendChild(askBtn);

      const delBtn = document.createElement("button");
      delBtn.className = "picked-chip-act del";
      delBtn.dataset.act = "del";
      delBtn.type = "button";
      delBtn.title = `Deselect #${idx + 1}`;
      delBtn.textContent = "×";
      extra.appendChild(delBtn);

      chip.replaceChildren(numBtn, extra);

      chip.addEventListener("pointerenter", (ev) => {
        if (ev.pointerType === "touch") return;
        openChipHover(item.id);
      });
      chip.addEventListener("pointerleave", (ev) => {
        if (ev.pointerType === "touch") return;
        const insideSafe = checkSafeZone(ev.clientX, ev.clientY);
        if (insideSafe && openHoverId === item.id && item.id !== focusedPickId && !closeHoverTimer) {
          scheduleCloseChipHover(item.id);
        }
      });

      numBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (focusedPickId === item.id) {
          focusedPickId = null;
          clearCloseTimer();
          openHoverId = null;
        } else {
          clearCloseTimer();
          focusedPickId = item.id;
          openHoverId = item.id;
        }
        applyChipOpenClasses();
      });
      numBtn.addEventListener("dblclick", (ev) => {
        ev.stopPropagation();
        if (src?.file) {
          jumpToSourceSafe(src.file, src.line);
          dismissAllChipOverlays();
        }
      });

      locBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (src?.file) jumpToSourceSafe(src.file, src.line);
        dismissAllChipOverlays();
      });

      if (jumpBtn && src?.file) {
        jumpBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          jumpToSourceSafe(src.file, src.line);
          dismissAllChipOverlays();
        });
      }
      if (callerBtn && hasCaller) {
        callerBtn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          jumpToSourceSafe(src.caller.file, src.caller.line);
          dismissAllChipOverlays();
        });
      }
      askBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        onAskAi(item.info);
        dismissAllChipOverlays();
      });
      delBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        removePickedById(item.id);
      });

      chipElsById.set(item.id, chip);
      overlayLayer.appendChild(chip);
      positionChipElement(chip, r);
    });

    if (hoveredStrokeId != null && strokeDelPos) mountStrokeDelChip();
  }

  function removePickedById(id) {
    const idx = picked.findIndex((p) => p.id === id);
    if (idx === -1) return;
    picked.splice(idx, 1);
    if (focusedPickId === id) focusedPickId = null;
    if (openHoverId === id) {
      clearCloseTimer();
      openHoverId = null;
    }
    renderOverlay();
    emitChange();
  }

  function hitTestElement(x, y) {
    try {
      const doc = iframe.contentDocument;
      if (!doc) return null;
      const els = doc.elementsFromPoint(x, y);
      for (const el of els) {
        if (el.tagName && el.tagName !== "HTML" && el.tagName !== "BODY") return el;
      }
      return null;
    } catch {
      return null;
    }
  }

  function addHitElementsFromStroke(stroke) {
    const pts = stroke?.points || [];
    const doc = iframe.contentDocument;
    if (!doc || pts.length === 0) return;
    const step = Math.max(1, Math.floor(pts.length / 12));
    for (let i = 0; i < pts.length; i += step) {
      const el = hitTestElement(pts[i].x, pts[i].y);
      if (el && !picked.some((p) => p.el === el)) {
        const info = describeElement(doc, el);
        if (info) {
          const item = { id: nextPickId++, el, info };
          picked.push(item);
        }
      }
    }
  }

  function localXY(ev) {
    const rect = canvas.getBoundingClientRect();
    return { x: ev.clientX - rect.left, y: ev.clientY - rect.top };
  }

  function finishStroke(commit = true) {
    if (!drawing) return;
    drawing = false;
    if (activePointerId != null) {
      try {
        canvas.releasePointerCapture(activePointerId);
      } catch {}
      activePointerId = null;
    }
    const finished = currentStroke;
    currentStroke = null;
    if (commit && finished && finished.points.length > 1) {
      addHitElementsFromStroke(finished);
      redrawCanvas();
      renderOverlay();
      emitChange();
    } else if (finished) {
      // Drop accidental single-pixel dot tap or cancelled stroke
      strokes = strokes.filter((s) => s.id !== finished.id);
      redrawCanvas();
    }
  }

  const onCanvasPointerMove = (ev) => {
    syncCanvasSize();
    const pt = localXY(ev);
    if (mode === "pick") {
      if (ev.pointerType === "touch") return;
      lastPickHoverPt = pt;
      syncModifierFromEvent(ev);
      updatePickHoverVisual();
      return;
    }
    if (mode === "draw" && drawing && currentStroke) {
      if (ev.pointerId !== activePointerId) return;
      currentStroke.points.push(pt);
      redrawCanvas();
    }
  };

  const onCanvasPointerLeave = () => {
    lastPickHoverPt = null;
    resetHoverSourceCache();
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
  };

  const onCanvasPointerDown = (ev) => {
    if (ev.button !== 0) return;
    syncCanvasSize();
    const pt = localXY(ev);
    if (mode === "pick") {
      const el = hitTestElement(pt.x, pt.y);
      if (!el || !iframe.contentDocument) {
        clearCloseTimer();
        openHoverId = null;
        focusedPickId = null;
        renderOverlay();
        return;
      }
      // Cmd/Ctrl+Click jumps straight to source WITHOUT adding to selection; Alt+Click jumps to caller!
      if (ev.metaKey || ev.ctrlKey || ev.altKey) {
        ev.preventDefault();
        const src = resolveHeexSourceCached(iframe.contentDocument, el);
        if (ev.altKey && src?.caller?.file) {
          jumpToSourceSafe(src.caller.file, src.caller.line);
        } else if (src?.file) {
          jumpToSourceSafe(src.file, src.line);
        }
        return;
      }
      const existing = picked.find((p) => p.el === el);
      if (existing) {
        removePickedById(existing.id);
        return;
      }
      const info = describeElement(iframe.contentDocument, el);
      if (info) {
        const item = { id: nextPickId++, el, info };
        picked.push(item);
        clearCloseTimer();
        if (ev.pointerType === "touch") {
          // On touch devices, immediately expand & pin the chip so Source/Caller/Ask AI are tappable
          focusedPickId = item.id;
          openHoverId = item.id;
          hoverBox.style.display = "none";
          hoverTip.style.display = "none";
        } else {
          // Stay compact by default so consecutive picks never block sibling elements
          focusedPickId = null;
          openHoverId = null;
        }
        renderOverlay();
        emitChange();
      }
      return;
    }
    if (mode === "draw") {
      if (drawing) return;
      if (focusedPickId !== null || openHoverId !== null) {
        clearCloseTimer();
        openHoverId = null;
        focusedPickId = null;
        renderOverlay();
      }
      hideStrokeHoverNow();
      drawing = true;
      activePointerId = ev.pointerId;
      currentStroke = { id: nextStrokeId++, points: [pt] };
      strokes.push(currentStroke);
      try {
        canvas.setPointerCapture(ev.pointerId);
      } catch {}
      redrawCanvas();
    }
  };

  const onCanvasDblClick = (ev) => {
    if (mode !== "pick") return;
    const pt = localXY(ev);
    const el = hitTestElement(pt.x, pt.y);
    if (!el || !iframe.contentDocument) return;
    const src = resolveHeexSourceCached(iframe.contentDocument, el);
    if (src?.file) {
      jumpToSourceSafe(src.file, src.line);
    }
  };

  const onCanvasPointerUp = (ev) => {
    if (!drawing || ev.pointerId !== activePointerId) return;
    finishStroke(true);
  };
  const onCanvasPointerCancel = (ev) => {
    if (!drawing || ev.pointerId !== activePointerId) return;
    finishStroke(false);
  };
  const onCanvasLostPointerCapture = (ev) => {
    if (!drawing || ev.pointerId !== activePointerId) return;
    finishStroke(true);
  };

  canvas.addEventListener("pointermove", onCanvasPointerMove);
  canvas.addEventListener("pointerleave", onCanvasPointerLeave);
  canvas.addEventListener("pointerdown", onCanvasPointerDown);
  canvas.addEventListener("dblclick", onCanvasDblClick);
  canvas.addEventListener("pointerup", onCanvasPointerUp);
  canvas.addEventListener("pointercancel", onCanvasPointerCancel);
  canvas.addEventListener("lostpointercapture", onCanvasLostPointerCapture);

  // Keep highlights synced if the user scrolls inside the LiveView iframe,
  // and forward pointermove from inside the iframe so chip & stroke hover safe-zones work in Interact mode too.
  let boundIframeWin = null;
  const onIframeScroll = () => {
    const pruned = pruneDisconnectedPicks();
    if (pruned || picked.length > 0) renderOverlay();
    if (pruned) emitChange();
  };
  const onIframePointerMove = (ev) => {
    if (openHoverId == null && strokes.length === 0) return;
    const ir = iframe.getBoundingClientRect();
    const vx = ir.left + ev.clientX;
    const vy = ir.top + ev.clientY;
    if (openHoverId != null) checkSafeZone(vx, vy);
    if (strokes.length > 0 && !drawing) updateStrokeHover(vx, vy);
  };
  const onIframePointerDown = () => {
    if (focusedPickId !== null || openHoverId !== null) {
      dismissAllChipOverlays();
    }
  };

  function unbindIframeEvents() {
    if (!boundIframeWin) return;
    try {
      boundIframeWin.removeEventListener("scroll", onIframeScroll);
      boundIframeWin.removeEventListener("pointermove", onIframePointerMove);
      boundIframeWin.removeEventListener("pointerdown", onIframePointerDown);
      delete boundIframeWin.__phxAnnotBound;
    } catch {}
    boundIframeWin = null;
  }

  function bindIframeEvents() {
    try {
      const iw = iframe.contentWindow;
      if (!iw) return;
      if (boundIframeWin && boundIframeWin !== iw) {
        unbindIframeEvents();
      }
      if (iw.__phxAnnotBound) return;
      iw.__phxAnnotBound = true;
      boundIframeWin = iw;
      iw.addEventListener("scroll", onIframeScroll, { passive: true });
      iw.addEventListener("pointermove", onIframePointerMove, { passive: true });
      iw.addEventListener("pointerdown", onIframePointerDown, { passive: true });
    } catch {}
  }

  const onIframeLoad = () => {
    resetHoverSourceCache();
    bindIframeEvents();
    if (pruneDisconnectedPicks()) {
      renderOverlay();
      emitChange();
    }
  };
  iframe.addEventListener("load", onIframeLoad);
  bindIframeEvents();

  function emitChange() {
    onChange(getPayload());
  }

  function setMode(nextMode) {
    finishStroke(true);
    mode = nextMode;
    lastPickHoverPt = null;
    resetHoverSourceCache();
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
    syncCanvasSize();
    if (mode === "interact") {
      canvas.style.pointerEvents = "none";
      canvas.style.cursor = "default";
      clearCloseTimer();
      openHoverId = null;
      focusedPickId = null;
    } else {
      canvas.style.pointerEvents = "auto";
      canvas.style.cursor = "crosshair";
    }
    canvas.style.touchAction = mode === "draw" ? "none" : "";
    redrawCanvas();
    renderOverlay();
  }

  function clearStrokes() {
    finishStroke(false);
    strokes = [];
    hideStrokeHoverNow();
    redrawCanvas();
    emitChange();
  }

  function clear() {
    finishStroke(false);
    strokes = [];
    picked = [];
    clearCloseTimer();
    hideStrokeHoverNow();
    resetHoverSourceCache();
    focusedPickId = null;
    openHoverId = null;
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
    redrawCanvas();
    renderOverlay();
    emitChange();
  }

  function captureAnnotatedPng() {
    if (strokes.length === 0 && picked.length === 0) return null;
    try {
      const rect = iframe.getBoundingClientRect();
      const w = Math.max(320, Math.round(rect.width));
      const h = Math.max(240, Math.round(rect.height));
      const off = document.createElement("canvas");
      off.width = w;
      off.height = h;
      const ctx = off.getContext("2d");

      ctx.fillStyle = "#020617";
      ctx.fillRect(0, 0, w, h);

      const doc = iframe.contentDocument;
      if (doc && doc.body) {
        const nodes = doc.body.querySelectorAll("header,section,form,div,button,input,select,h1,h2,h3,span,a");
        for (const el of nodes) {
          const r = el.getBoundingClientRect();
          if (r.width < 4 || r.height < 4 || r.bottom < 0 || r.top > h) continue;
          const st = doc.defaultView.getComputedStyle(el);
          if (st.backgroundColor && st.backgroundColor !== "rgba(0, 0, 0, 0)" && st.backgroundColor !== "transparent") {
            ctx.fillStyle = st.backgroundColor;
            ctx.fillRect(r.x, r.y, r.width, r.height);
          }
          if (parseFloat(st.borderTopWidth) > 0 && st.borderTopColor) {
            ctx.strokeStyle = st.borderTopColor;
            ctx.lineWidth = 1;
            ctx.strokeRect(r.x, r.y, r.width, r.height);
          }
        }
        const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
        let tNode;
        while ((tNode = walker.nextNode())) {
          const txt = tNode.nodeValue.trim();
          if (!txt || !tNode.parentElement) continue;
          const range = doc.createRange();
          range.selectNodeContents(tNode);
          const r = range.getBoundingClientRect();
          if (r.width < 2 || r.height < 2 || r.bottom < 0 || r.top > h) continue;
          const st = doc.defaultView.getComputedStyle(tNode.parentElement);
          ctx.fillStyle = st.color || "#e2e8f0";
          ctx.font = `${st.fontWeight || "400"} ${st.fontSize || "13px"} sans-serif`;
          ctx.fillText(txt.slice(0, 80), r.x, r.y + Math.min(r.height, 14));
        }
      }

      // Draw picked boxes onto schematic PNG
      refreshRects();
      picked.forEach((item, i) => {
        const r = item.info.rect;
        ctx.strokeStyle = "#818cf8";
        ctx.lineWidth = 2;
        ctx.strokeRect(r.x, r.y, r.w, r.h);
        ctx.fillStyle = "#4f46e5";
        ctx.fillRect(r.x, Math.max(0, r.y - 18), 22, 18);
        ctx.fillStyle = "#fff";
        ctx.font = "bold 11px ui-monospace, monospace";
        ctx.fillText(`#${i + 1}`, r.x + 4, Math.max(13, r.y - 5));
      });

      ctx.drawImage(canvas, 0, 0, w, h);
      return off.toDataURL("image/png");
    } catch {
      return null;
    }
  }

  function getPayload() {
    return {
      count: picked.length,
      strokeCount: strokes.length,
      elements: picked.map((p) => p.info),
      items: picked.map((p) => ({ id: p.id, info: p.info })),
      capturePng: captureAnnotatedPng,
    };
  }

  const ro = new ResizeObserver(() => {
    const pruned = pruneDisconnectedPicks();
    syncCanvasSize();
    renderOverlay();
    if (pruned) emitChange();
  });
  ro.observe(iframe);
  syncCanvasSize();

  function destroy() {
    finishStroke(false);
    clearCloseTimer();
    clearStrokeCloseTimer();
    resetHoverSourceCache();
    window.removeEventListener("pointermove", onWindowPointerMove);
    document.removeEventListener("mouseleave", onDocMouseLeave);
    document.removeEventListener("pointerdown", onDocPointerDown);
    window.removeEventListener("keydown", onWindowKeyDown);
    window.removeEventListener("keyup", onWindowKeyUp);
    window.removeEventListener("blur", onWindowBlur);
    canvas.style.touchAction = "";
    canvas.removeEventListener("pointermove", onCanvasPointerMove);
    canvas.removeEventListener("pointerleave", onCanvasPointerLeave);
    canvas.removeEventListener("pointerdown", onCanvasPointerDown);
    canvas.removeEventListener("dblclick", onCanvasDblClick);
    canvas.removeEventListener("pointerup", onCanvasPointerUp);
    canvas.removeEventListener("pointercancel", onCanvasPointerCancel);
    canvas.removeEventListener("lostpointercapture", onCanvasLostPointerCapture);
    iframe.removeEventListener("load", onIframeLoad);
    unbindIframeEvents();
    try {
      ro.disconnect();
    } catch {}
    strokes = [];
    picked = [];
    focusedPickId = null;
    openHoverId = null;
    hoveredStrokeId = null;
    strokeDelPos = null;
    strokeDelEl = null;
    chipElsById.clear();
    overlayLayer.replaceChildren();
    hoverBox.style.display = "none";
    hoverTip.style.display = "none";
  }

  return {
    setMode,
    getMode: () => mode,
    clear,
    clearStrokes,
    removePickedById,
    removeStrokeById,
    getPayload,
    syncCanvasSize,
    destroy,
  };
}
