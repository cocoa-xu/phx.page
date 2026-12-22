// phx.page Site IDE Worker (phx.page, staging.phx.page, sandbox.phx.page, and
// sandbox-staging.phx.page).
// Guards unbridged /?__vm=... and /__vm/* URLs with 503 no-store, serves policy
// pages (/terms, /privacy, /abuse), per-site /robots.txt, RFC 9116 security.txt,
// and dedicated sandbox /runtime_config.js flags with full COOP/COEP headers.
import {
  SITE_BASE_SECURITY_HEADERS,
  maybeHttpsRedirect,
  isPolicyHtmlPath,
  hasVmGuardTarget,
  methodNotAllowedResponse,
  vmGuard503Response,
} from "../shared/site_http.js";

const DEFAULT_SANDBOX_HOSTS = new Set(["sandbox.phx.page", "sandbox-staging.phx.page"]);

const SECURITY_TXT_BODY = [
  "Contact: mailto:security@phx.page",
  "Contact: mailto:security@phx.direct",
  "Contact: https://github.com/cocoa-xu/phx.page/security/advisories/new",
  "Expires: 2027-12-22T00:00:00Z",
  "Preferred-Languages: en, zh",
  "Canonical: https://phx.page/.well-known/security.txt",
  "Policy: https://phx.page/terms",
  "",
].join("\n");

const PROD_ROBOTS_TXT_BODY = "User-agent: *\nAllow: /\nDisallow: /__vm/\n";
const STAGING_ROBOTS_TXT_BODY = "User-agent: *\nDisallow: /\n";

function parseSandboxHosts(env) {
  const raw = typeof env?.SANDBOX_HOSTS === "string" ? env.SANDBOX_HOSTS : "";
  const list = raw
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
  return list.length > 0 ? new Set(list) : DEFAULT_SANDBOX_HOSTS;
}

function isSandboxHost(url, env) {
  const host = String(url?.hostname || "").trim().toLowerCase();
  return Boolean(host) && parseSandboxHosts(env).has(host);
}

function normalizeOriginString(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === "https:" ? parsed.origin : "";
  } catch {
    return "";
  }
}

function resolveSandboxConfigOrigins(url, env) {
  const host = String(url?.hostname || "").trim().toLowerCase();
  const defaultPrimary =
    host === "sandbox-staging.phx.page" ? "https://staging.phx.page" : "https://phx.page";
  const primaryOrigin = normalizeOriginString(env?.PRIMARY_ORIGIN) || defaultPrimary;
  const sandboxOrigin = normalizeOriginString(env?.SANDBOX_ORIGIN) || url.origin;
  return { primaryOrigin, sandboxOrigin };
}

function getSiteSecurityHeaders(env, { sandboxHost = false } = {}) {
  if (!sandboxHost && env?.ALLOW_INDEXING === "1") {
    return SITE_BASE_SECURITY_HEADERS;
  }
  return {
    "X-Robots-Tag": "noindex, nofollow",
    ...SITE_BASE_SECURITY_HEADERS,
  };
}

function serveStaticPlainText(request, env, body, { sandboxHost = false } = {}) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}

async function serveSandboxRuntimeConfig(request, env, url) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost: true });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }
  const assetRes = await env.ASSETS.fetch(
    new Request(new URL("/runtime_config.js", url.origin), { method: "GET" })
  );
  if (!assetRes.ok) {
    return new Response("Runtime config unavailable", {
      status: assetRes.status,
      headers: {
        ...secHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const baseJs = await assetRes.text();
  const { primaryOrigin, sandboxOrigin } = resolveSandboxConfigOrigins(url, env);
  const sandboxPatch = JSON.stringify({
    isSandboxOrigin: true,
    primaryOrigin,
    sandboxOrigin,
  });
  const combinedJs =
    `${baseJs.replace(/\s*$/, "")}\n` +
    `window.__PHX_CONFIG__ = Object.assign({}, window.__PHX_CONFIG__ || {}, ${sandboxPatch});\n`;

  return new Response(request.method === "HEAD" ? null : combinedJs, {
    status: 200,
    headers: {
      ...secHeaders,
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-cache",
    },
  });
}

async function serveTermsHtml(request, env, origin, { sandboxHost = false } = {}) {
  const secHeaders = getSiteSecurityHeaders(env, { sandboxHost });
  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowedResponse(secHeaders);
  }

  // With Cloudflare Assets default html_handling ("auto-trailing-slash"), fetching "/terms"
  // returns 200 OK for terms.html; fall back to "/terms.html" if extensionless lookup misses.
  let assetRes = await env.ASSETS.fetch(
    new Request(new URL("/terms", origin), {
      method: request.method,
      headers: request.headers,
    })
  );
  if (
    assetRes.status === 404 ||
    (assetRes.status >= 300 && assetRes.status < 400 && assetRes.status !== 304)
  ) {
    assetRes = await env.ASSETS.fetch(
      new Request(new URL("/terms.html", origin), {
        method: request.method,
        headers: request.headers,
      })
    );
  }

  if (!assetRes.ok && assetRes.status !== 304) {
    return new Response("Terms page unavailable", {
      status: assetRes.status,
      headers: {
        ...secHeaders,
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const headers = new Headers(assetRes.headers);
  if (!headers.has("Content-Type")) {
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  for (const [k, v] of Object.entries(secHeaders)) {
    headers.set(k, v);
  }
  if (!sandboxHost && env?.ALLOW_INDEXING === "1") {
    headers.delete("X-Robots-Tag");
  }
  headers.set("Cache-Control", "no-cache");

  return new Response(request.method === "HEAD" || assetRes.status === 304 ? null : assetRes.body, {
    status: assetRes.status,
    headers,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const redirect = maybeHttpsRedirect(url);
    if (redirect) return redirect;

    const sandboxHost = isSandboxHost(url, env);
    if (hasVmGuardTarget(url)) {
      return vmGuard503Response(
        request,
        SITE_BASE_SECURITY_HEADERS,
        "Service worker not active yet; waiting for Phoenix VM bridge."
      );
    }
    if (url.pathname === "/.well-known/security.txt") {
      return serveStaticPlainText(request, env, SECURITY_TXT_BODY, { sandboxHost });
    }
    if (url.pathname === "/robots.txt") {
      const allowIndexing = !sandboxHost && env?.ALLOW_INDEXING === "1";
      return serveStaticPlainText(
        request,
        env,
        allowIndexing ? PROD_ROBOTS_TXT_BODY : STAGING_ROBOTS_TXT_BODY,
        { sandboxHost }
      );
    }
    if (sandboxHost && url.pathname === "/runtime_config.js") {
      return serveSandboxRuntimeConfig(request, env, url);
    }
    if (isPolicyHtmlPath(url.pathname)) {
      return serveTermsHtml(request, env, url.origin, { sandboxHost });
    }

    const allowIndexing = !sandboxHost && env?.ALLOW_INDEXING === "1";
    const res = await env.ASSETS.fetch(request);
    if (
      (allowIndexing || res.headers.get("X-Robots-Tag") === "noindex, nofollow") &&
      res.headers.has("Strict-Transport-Security") &&
      res.headers.has("X-Content-Type-Options") &&
      res.headers.has("X-Frame-Options") &&
      res.headers.has("Content-Security-Policy") &&
      res.headers.has("Cross-Origin-Opener-Policy") &&
      res.headers.has("Cross-Origin-Embedder-Policy")
    ) {
      return res;
    }

    const headers = new Headers(res.headers);
    if (!allowIndexing) {
      headers.set("X-Robots-Tag", "noindex, nofollow");
    }
    for (const [k, v] of Object.entries(SITE_BASE_SECURITY_HEADERS)) {
      if (!headers.has(k)) headers.set(k, v);
    }
    return new Response(request.method === "HEAD" || res.status === 304 ? null : res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  },
};
