// ============================================================================
// Pure Edge Fetch Router for phx-page-mcp-staging (Node-testable, zero CF globals)
// ============================================================================
import { validateEdgeRequest } from "./relay_auth.js";

export async function handleWorkerFetch(request, env) {
  const checked = validateEdgeRequest(request, env);
  if (!checked.ok) return checked.response;

  const stub = env.MCP_ROOMS.get(env.MCP_ROOMS.idFromName(checked.sessionId));
  const headers = new Headers(request.headers);
  for (const key of Array.from(headers.keys())) {
    if (key.toLowerCase().startsWith("x-phx-mcp-")) headers.delete(key);
  }
  headers.set("x-phx-mcp-kind", checked.kind);
  headers.set("x-phx-mcp-sid", checked.sessionId);
  if (checked.origin) headers.set("x-phx-mcp-origin", checked.origin);
  if (checked.secret) headers.set("x-phx-mcp-secret", checked.secret);
  if (checked.accept) {
    headers.set("x-phx-mcp-wants-json", checked.accept.wantsJson ? "1" : "0");
    headers.set("x-phx-mcp-wants-sse", checked.accept.wantsSse ? "1" : "0");
  }
  const init = {
    method: request.method,
    headers,
    signal: request.signal,
  };
  if (request.method === "POST") {
    init.body = request.body;
    init.duplex = "half";
  }
  return stub.fetch(new Request(request.url, init));
}
