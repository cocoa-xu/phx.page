// ============================================================================
// phx.page Staging P2P WebRTC Signaling Worker (Cloudflare Durable Objects)
// Domain: wss://signal-staging.phx.page/__signal?room=<roomId>[&role=host|viewer]
// ============================================================================
import { DurableObject } from "cloudflare:workers";
import {
  handleRoomAlarm,
  handleRoomClose,
  handleRoomFetch,
  handleRoomMessage,
  handleWorkerFetch,
} from "./protocol.js";

export class SignalRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx = ctx;
    this.env = env;
    if (
      typeof WebSocketRequestResponsePair !== "undefined" &&
      typeof this.ctx?.setWebSocketAutoResponse === "function"
    ) {
      this.ctx.setWebSocketAutoResponse(
        new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}')
      );
    }
  }

  async fetch(request) {
    return handleRoomFetch(this.ctx, this.env, request);
  }

  async alarm() {
    return handleRoomAlarm(this.ctx);
  }

  async webSocketMessage(ws, message) {
    return handleRoomMessage(this.ctx, this.env, ws, message);
  }

  async webSocketClose(ws) {
    return handleRoomClose(this.ctx, ws);
  }

  async webSocketError(ws) {
    return handleRoomClose(this.ctx, ws);
  }
}

export default {
  async fetch(request, env) {
    return handleWorkerFetch(request, env);
  },
};
