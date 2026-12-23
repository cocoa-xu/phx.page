// ============================================================================
// phx.page Staging Browser-Tab MCP Streamable HTTP Relay Worker
// Domain: https://mcp-staging.phx.page
// ============================================================================
import { DurableObject } from "cloudflare:workers";
import { createMcpRelayRoom } from "./relay_room.js";
import { handleWorkerFetch } from "./relay_worker.js";

export class McpRelayRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.room = createMcpRelayRoom(ctx, env);
    if (
      typeof WebSocketRequestResponsePair !== "undefined" &&
      typeof ctx?.setWebSocketAutoResponse === "function"
    ) {
      ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}')
      );
    }
  }

  async fetch(request) {
    return this.room.fetch(request);
  }

  async webSocketMessage(ws, message) {
    return this.room.webSocketMessage(ws, message);
  }

  async webSocketClose(ws) {
    return this.room.webSocketClose(ws);
  }

  async webSocketError(ws) {
    return this.room.webSocketError(ws);
  }

  async alarm() {
    return this.room.alarm();
  }
}

export default {
  async fetch(request, env) {
    return handleWorkerFetch(request, env);
  },
};
