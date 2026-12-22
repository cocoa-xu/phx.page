// Single clipboard copy (with input-selection and textarea fallback) and
// Blob file download helper shared across workstation and cluster views.

export async function copyTextWithFallback(
  text,
  {
    fallbackInput = null,
    nav = typeof navigator !== "undefined" ? navigator : null,
    doc = typeof document !== "undefined" ? document : null,
  } = {}
) {
  const str = String(text ?? "");
  try {
    if (nav?.clipboard?.writeText) {
      await nav.clipboard.writeText(str);
      return true;
    }
  } catch {}

  if (fallbackInput && typeof fallbackInput.select === "function") {
    try {
      fallbackInput.focus?.();
      fallbackInput.select();
      if (doc && typeof doc.execCommand === "function" && doc.execCommand("copy")) {
        return true;
      }
    } catch {}
  }

  if (!doc || !doc.body || typeof doc.createElement !== "function") return false;
  let ta = null;
  try {
    ta = doc.createElement("textarea");
    ta.value = str;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    ta.style.opacity = "0";
    ta.style.pointerEvents = "none";
    ta.style.fontSize = "16px";
    doc.body.appendChild(ta);
    ta.focus?.();
    ta.select?.();
    ta.setSelectionRange?.(0, str.length);
    return typeof doc.execCommand === "function" ? Boolean(doc.execCommand("copy")) : false;
  } catch {
    return false;
  } finally {
    if (ta) {
      try {
        ta.value = "";
      } catch {}
      if (ta.parentNode) {
        try {
          ta.parentNode.removeChild(ta);
        } catch {}
      } else {
        try {
          ta.remove?.();
        } catch {}
      }
    }
  }
}

export function triggerBlobDownload(
  content,
  filename,
  {
    mimeType = "application/octet-stream",
    doc = typeof document !== "undefined" ? document : null,
    urlApi = typeof URL !== "undefined" ? URL : null,
  } = {}
) {
  if (!doc || !doc.body || !urlApi || typeof urlApi.createObjectURL !== "function") {
    return false;
  }
  const blob = content instanceof Blob ? content : new Blob([content], { type: mimeType });
  const objectUrl = urlApi.createObjectURL(blob);
  const a = doc.createElement("a");
  a.href = objectUrl;
  a.download = String(filename || "download");
  a.style.display = "none";
  doc.body.appendChild(a);
  try {
    a.click();
    return true;
  } finally {
    a.remove();
    setTimeout(() => {
      try {
        urlApi.revokeObjectURL(objectUrl);
      } catch {}
    }, 1500);
  }
}
