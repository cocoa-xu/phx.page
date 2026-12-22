// Viewer-Side WebRTC P2P Client & Service Worker HostToken Bridge Entry (:4000 ONLY)

export { computeClusterViewerKnockToken } from "./cluster_crypto.js";
export {
  pruneShareSecretStorage,
  clearRoomSecretStorage,
} from "./__phx/share/etag_cache.js";
export {
  sanitizeClusterNodeLabel,
  resolveClusterRouteDisplay,
  buildClusterSignalWsUrl,
  getOrCreateClusterViewerSeed,
} from "./__phx/share/cluster_failover.js";
export { createP2pViewerClient } from "./__phx/share/viewer_client.js";
export { sanitizeGuestTitle } from "./__phx/share/viewer_shell.js";
import { bootShareViewerPage } from "./__phx/share/viewer_shell.js";

if (typeof document !== "undefined" && document.getElementById("viewer-frame")) {
  bootShareViewerPage();
}
