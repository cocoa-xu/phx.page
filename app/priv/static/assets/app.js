(() => {
  const csrfMeta = document.querySelector("meta[name='csrf-token']");
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";
  const Socket = window.Phoenix && window.Phoenix.Socket;
  const LiveSocket = window.LiveView && window.LiveView.LiveSocket;
  if (!Socket || !LiveSocket) {
    console.error("[demo] Missing Phoenix.Socket or LiveView.LiveSocket globals");
    return;
  }
  const liveSocket = new LiveSocket("/live", Socket, {
    params: { _csrf_token: csrfToken },
    longPollFallbackMs: 2500,
  });
  liveSocket.connect();
  window.liveSocket = liveSocket;
})();
