// Extracted HTTP 451 legal-suspension HTML template for infra/site/share-worker.js.

export const SUSPENDED_451_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>phx.page | Preview Suspended</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #060608;
      --card: #0d0d12;
      --border: rgba(255, 255, 255, 0.08);
      --text: #ededf0;
      --text-dim: #a1a1ad;
      --text-muted: #6c6c78;
      --accent: #f97316;
      --danger: #f87171;
      --danger-bg: rgba(248, 113, 113, 0.1);
      --danger-border: rgba(248, 113, 113, 0.25);
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      min-height: 100%;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    .wrap {
      min-height: 100dvh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }
    .card {
      width: 100%;
      max-width: 520px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 28px;
    }
    .badge {
      display: inline-block;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.02em;
      color: var(--danger);
      background: var(--danger-bg);
      border: 1px solid var(--danger-border);
      margin-bottom: 14px;
    }
    h1 {
      margin: 0 0 10px;
      font-size: 20px;
      font-weight: 600;
      line-height: 1.3;
    }
    p {
      margin: 0 0 14px;
      font-size: 14px;
      line-height: 1.6;
      color: var(--text-dim);
    }
    a {
      color: var(--accent);
      text-decoration: none;
    }
    a:hover {
      text-decoration: underline;
    }
    .footer {
      margin-top: 20px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 12px;
      color: var(--text-muted);
    }
  </style>
</head>
<body>
  <main class="wrap">
    <article class="card">
      <span class="badge">HTTP 451</span>
      <h1>Preview Suspended</h1>
      <p>This shared preview has been suspended for an Acceptable Use Policy violation.</p>
      <p>Review our <a href="https://phx.page/terms#abuse">Acceptable Use and Takedown Policy</a> or contact <a href="mailto:abuse@phx.page">abuse@phx.page</a> or <a href="mailto:abuse@phx.direct">abuse@phx.direct</a> regarding this suspension.</p>
      <footer class="footer">
        <span>phx.page</span>
        <a href="https://phx.page/terms#abuse">Policy and Appeals</a>
      </footer>
    </article>
  </main>
</body>
</html>
`;
