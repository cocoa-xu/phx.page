// Strictly-allowlisted /__git/{github,gitlab}/* archive mirror SSRF validators
// and target builders shared by infra/images-worker and scripts/dev_server.mjs.

export const GIT_MAX_PATH_LEN = 512;
export const GIT_MAX_RESPONSE_BYTES = 32 * 1024 * 1024; // 32 MiB
export const GIT_MAX_REDIRECTS = 2;
export const GIT_COMMIT_SHA_RE = /^[0-9a-f]{40}$/i;
const GIT_OWNER_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const GIT_REPO_SEG_RE = /^[A-Za-z0-9._-]{1,100}$/;
const GIT_REF_SEG_RE = /^[A-Za-z0-9._-]{1,128}$/;
export const GIT_EXPOSE_HEADERS = "Content-Length, Content-Type, ETag, X-Phx-Git-Host";

export const GIT_SAFE_REQUEST_HEADERS = Object.freeze([
  "If-None-Match",
  "If-Modified-Since",
]);

export const GIT_SAFE_RESPONSE_HEADERS = Object.freeze([
  ["content-type", "Content-Type"],
  ["etag", "ETag"],
  ["last-modified", "Last-Modified"],
]);

export function validateGitRef(ref) {
  if (typeof ref !== "string" || !ref || ref.length > 200) {
    return { ok: false, error: "Invalid git ref" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(ref) ||
    /\s/.test(ref) ||
    ref.startsWith("/") ||
    ref.endsWith("/") ||
    ref.startsWith("-") ||
    ref.includes("//") ||
    ref.includes("..") ||
    ref.includes("\\") ||
    ref.includes("?") ||
    ref.includes("#") ||
    ref.includes("@") ||
    ref.includes("%") ||
    ref.includes(":")
  ) {
    return { ok: false, error: "Invalid git ref" };
  }
  const segs = ref.split("/");
  if (segs.length === 0 || segs.length > 10) {
    return { ok: false, error: "Invalid git ref" };
  }
  for (const seg of segs) {
    if (!seg || seg === "." || seg === ".." || !GIT_REF_SEG_RE.test(seg) || seg.includes("..")) {
      return { ok: false, error: "Invalid git ref segment" };
    }
  }
  return { ok: true, ref, segments: segs };
}

export function decodeGitQuerySha(rawQuery) {
  const m = /^sha=([A-Za-z0-9._/%-]{1,256})$/.exec(rawQuery);
  if (!m) return { ok: false, error: "Invalid git query parameter" };
  const rawVal = m[1];
  if (/%(?![0-9A-Fa-f]{2})/.test(rawVal)) {
    return { ok: false, error: "Malformed percent-encoding in sha parameter" };
  }
  let decoded;
  try {
    decoded = decodeURIComponent(rawVal);
  } catch {
    return { ok: false, error: "Malformed percent-encoding in sha parameter" };
  }
  if (decoded.includes("%")) {
    return { ok: false, error: "Double-encoded sha parameter is not allowed" };
  }
  return validateGitRef(decoded);
}

export function resolveGitMirrorTarget(rawTarget) {
  if (typeof rawTarget !== "string" || !rawTarget.startsWith("/__git/")) {
    return { ok: false, status: 404, error: "Not Found" };
  }
  if (rawTarget.length > GIT_MAX_PATH_LEN) {
    return { ok: false, status: 400, error: "Path exceeds maximum length" };
  }
  if (
    /[\u0000-\u001f\u007f]/.test(rawTarget) ||
    /\s/.test(rawTarget) ||
    rawTarget.includes("\\") ||
    rawTarget.includes("#") ||
    rawTarget.includes("@") ||
    rawTarget.includes("..") ||
    rawTarget.includes("//")
  ) {
    return { ok: false, status: 400, error: "Invalid git archive path" };
  }

  const qIdx = rawTarget.indexOf("?");
  const rawPath = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? "" : rawTarget.slice(qIdx + 1);
  if (rawQuery.includes("?")) {
    return { ok: false, status: 400, error: "Invalid git query string" };
  }
  if (rawPath.includes("%") || rawPath.includes(":")) {
    return { ok: false, status: 400, error: "Disallowed characters in git archive path" };
  }

  if (rawPath.startsWith("/__git/github/")) {
    if (rawQuery !== "") {
      return { ok: false, status: 400, error: "Query parameters are not allowed on GitHub routes" };
    }
    const rest = rawPath.slice("/__git/github/".length);
    if (!rest || rest.startsWith("/") || rest.endsWith("/")) {
      return { ok: false, status: 400, error: "Invalid GitHub archive path" };
    }
    const parts = rest.split("/");
    if (parts.length < 3 || parts[2] !== "tar.gz") {
      return { ok: false, status: 404, error: "Unknown GitHub archive route" };
    }
    const owner = parts[0];
    const repo = parts[1];
    if (!GIT_OWNER_RE.test(owner)) return { ok: false, status: 400, error: "Invalid GitHub owner" };
    if (
      !GIT_REPO_SEG_RE.test(repo) ||
      repo === "." ||
      repo === ".." ||
      repo.includes("..") ||
      repo.startsWith("-")
    ) {
      return { ok: false, status: 400, error: "Invalid GitHub repository name" };
    }
    let ref = null;
    if (parts.length > 3) {
      const refCheck = validateGitRef(parts.slice(3).join("/"));
      if (!refCheck.ok) return { ok: false, status: 400, error: refCheck.error };
      ref = refCheck.ref;
    }
    const upstreamRef = ref || "HEAD";
    let targetUrl;
    try {
      targetUrl = new URL(`https://codeload.github.com/${owner}/${repo}/tar.gz/${upstreamRef}`);
    } catch {
      return { ok: false, status: 400, error: "Invalid GitHub upstream URL" };
    }
    if (
      targetUrl.protocol !== "https:" ||
      targetUrl.origin !== "https://codeload.github.com" ||
      targetUrl.pathname !== `/${owner}/${repo}/tar.gz/${upstreamRef}` ||
      targetUrl.search !== "" ||
      targetUrl.hash !== "" ||
      targetUrl.username !== "" ||
      targetUrl.password !== ""
    ) {
      return { ok: false, status: 403, error: "Upstream origin containment check failed" };
    }
    return {
      ok: true,
      provider: "github",
      gitHost: "codeload.github.com",
      owner,
      repo,
      projectPath: `${owner}/${repo}`,
      ref,
      isCommitSha: Boolean(ref && GIT_COMMIT_SHA_RE.test(ref)),
      targetUrl,
      allowedRedirectHosts: new Set(["codeload.github.com"]),
    };
  }

  if (rawPath.startsWith("/__git/gitlab/")) {
    const rest = rawPath.slice("/__git/gitlab/".length);
    if (!rest || rest.startsWith("/") || rest.endsWith("/")) {
      return { ok: false, status: 400, error: "Invalid GitLab archive path" };
    }
    const parts = rest.split("/");
    const archIdx = parts.indexOf("archive.tar.gz");
    if (archIdx < 2) return { ok: false, status: 404, error: "Unknown GitLab archive route" };
    const projectSegments = parts.slice(0, archIdx);
    if (projectSegments.length < 2 || projectSegments.length > 10) {
      return { ok: false, status: 400, error: "Invalid GitLab project path" };
    }
    for (const seg of projectSegments) {
      if (
        !GIT_REPO_SEG_RE.test(seg) ||
        seg === "." ||
        seg === ".." ||
        seg.includes("..") ||
        seg.startsWith(".") ||
        seg.startsWith("-")
      ) {
        return { ok: false, status: 400, error: "Invalid GitLab project path segment" };
      }
    }
    const pathRefRaw = archIdx < parts.length - 1 ? parts.slice(archIdx + 1).join("/") : null;
    let queryRef = null;
    if (rawQuery !== "") {
      const shaCheck = decodeGitQuerySha(rawQuery);
      if (!shaCheck.ok) return { ok: false, status: 400, error: shaCheck.error };
      queryRef = shaCheck.ref;
    }
    if (pathRefRaw && queryRef) {
      return { ok: false, status: 400, error: "Ambiguous GitLab ref specification" };
    }
    let ref = null;
    if (pathRefRaw !== null) {
      const refCheck = validateGitRef(pathRefRaw);
      if (!refCheck.ok) return { ok: false, status: 400, error: refCheck.error };
      ref = refCheck.ref;
    } else if (queryRef !== null) {
      ref = queryRef;
    }

    const encodedProject = projectSegments.map((s) => encodeURIComponent(s)).join("%2F");
    const expectedPath = `/api/v4/projects/${encodedProject}/repository/archive.tar.gz`;
    const expectedSearch = ref ? `?sha=${encodeURIComponent(ref)}` : "";
    let targetUrl;
    try {
      targetUrl = new URL(`https://gitlab.com${expectedPath}${expectedSearch}`);
    } catch {
      return { ok: false, status: 400, error: "Invalid GitLab upstream URL" };
    }
    if (
      targetUrl.protocol !== "https:" ||
      targetUrl.origin !== "https://gitlab.com" ||
      targetUrl.pathname !== expectedPath ||
      targetUrl.search !== expectedSearch ||
      targetUrl.hash !== "" ||
      targetUrl.username !== "" ||
      targetUrl.password !== ""
    ) {
      return { ok: false, status: 403, error: "Upstream origin containment check failed" };
    }
    return {
      ok: true,
      provider: "gitlab",
      gitHost: "gitlab.com",
      owner: projectSegments[0],
      repo: projectSegments[projectSegments.length - 1],
      projectPath: projectSegments.join("/"),
      ref,
      isCommitSha: Boolean(ref && GIT_COMMIT_SHA_RE.test(ref)),
      targetUrl,
      allowedRedirectHosts: new Set(["gitlab.com"]),
    };
  }

  return { ok: false, status: 404, error: "Unknown git archive mirror prefix" };
}

export function isAllowedGitRedirect(location, currentUrl, resolved) {
  if (!location || /[\u0000-\u001f\u007f]/.test(location) || location.includes("\\")) return null;
  let nextUrl;
  try {
    nextUrl = new URL(location, currentUrl);
  } catch {
    return null;
  }
  if (
    nextUrl.protocol !== "https:" ||
    nextUrl.port !== "" ||
    !resolved.allowedRedirectHosts.has(nextUrl.hostname.toLowerCase()) ||
    nextUrl.username !== "" ||
    nextUrl.password !== "" ||
    nextUrl.hash !== ""
  ) {
    return null;
  }
  const pathname = nextUrl.pathname;
  if (
    /[\u0000-\u001f\u007f]/.test(pathname) ||
    /\s/.test(pathname) ||
    pathname.includes("..") ||
    pathname.includes("//") ||
    pathname.includes("\\") ||
    pathname.includes("@")
  ) {
    return null;
  }
  if (resolved.provider === "github") {
    if (nextUrl.search !== "" || pathname.includes("%")) return null;
    if (
      !/^\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}\/[A-Za-z0-9._-]{1,100}\/tar\.gz\/[A-Za-z0-9._/-]+$/.test(
        pathname
      )
    ) {
      return null;
    }
    const segs = pathname.slice(1).split("/");
    if (segs.length < 4 || !validateGitRef(segs.slice(3).join("/")).ok) return null;
    return nextUrl;
  }
  if (resolved.provider === "gitlab") {
    const m = /^\/api\/v4\/projects\/([A-Za-z0-9._%-]+)\/repository\/archive\.tar\.gz$/.exec(pathname);
    if (!m || /%(?![0-9A-Fa-f]{2})/.test(m[1])) return null;
    let decodedProj;
    try {
      decodedProj = decodeURIComponent(m[1]);
    } catch {
      return null;
    }
    if (decodedProj.includes("%") || decodedProj.includes("..") || decodedProj.includes("\\")) {
      return null;
    }
    const segs = decodedProj.split("/");
    if (segs.length < 2 || segs.length > 10) return null;
    for (const seg of segs) {
      if (
        !GIT_REPO_SEG_RE.test(seg) ||
        seg === "." ||
        seg === ".." ||
        seg.startsWith(".") ||
        seg.startsWith("-")
      ) {
        return null;
      }
    }
    if (nextUrl.search !== "" && !decodeGitQuerySha(nextUrl.search.slice(1)).ok) return null;
    return nextUrl;
  }
  return null;
}
