# Security Policy

## Architecture and Threat Model

`phx.page` runs the entire Elixir, Phoenix LiveView, SQLite, PostgreSQL 17, LiveDebugger, and Expert LSP environment inside a local WebAssembly Linux sandbox in your browser tab. There is no application backend, no user account database, and no analytics or telemetry.

Key isolation boundaries include the following properties.

- Your source files, Mix caches, and databases live locally inside your browser Origin Private File System (OPFS) or an explicitly selected local source folder.
- Optional BYOK AI provider keys are stored in memory for the current session only and are never written to OPFS, `localStorage`, or any server controlled by `phx.page`.
- Live Share (`live.phx.page`) and permanent-key multi-tab clusters (`*.phx.direct`) stream previews peer-to-peer over DTLS-encrypted WebRTC DataChannels. Decryption secrets stay inside the URL `#k=` fragment and are never transmitted to edge workers or the Cloudflare signaling worker.
- Guest access defaults to host approval mode. Guests prove knowledge of the room or cluster secret with a zero-knowledge knock digest before taking a slot or receiving ICE/TURN credentials.
- Preboot VM snapshots mix fresh browser CSPRNG entropy into `/dev/urandom` and rotate the default `secret_key_base` and BEAM `:rand` state on every session boot.

## Reporting a Vulnerability

Please report suspected security vulnerabilities affecting `phx.page`, `live.phx.page`, `*.phx.direct`, or `signal.phx.page` privately rather than opening a public GitHub issue.

- **GitHub Security Advisories** [Submit a private advisory](https://github.com/cocoa-xu/phx.page/security/advisories/new)
- **Security Email** [security@phx.page](mailto:security@phx.page) or [security@phx.direct](mailto:security@phx.direct)
- **RFC 9116 Contact File** [https://phx.page/.well-known/security.txt](https://phx.page/.well-known/security.txt)

Include affected URLs or components, reproduction steps, impact assessment, and any proof-of-concept details needed to verify the issue.

## In-Scope Components

- **Post-Quantum Handshake and Key Isolation** ML-DSA-87 cluster identity and certificate validation, MLKEM1024-P384 and PSK enrollment handshakes, `#k=` URL fragment secrecy, and viewer knock proof derivation.
- **Signaling Worker** `signal.phx.page` (`infra/signal-worker/`) strict origin allowlists, subdomain origin binding, zero-knowledge knock verification, Durable Object routing, rate limits, and revocation endpoints.
- **Viewer Edge Router** `share-worker.js` (`infra/site/share-worker.js`) wildcard `*.phx.direct` subdomain validation, apex redirect rules, security headers, and abuse enforcement.
- **Browser Sandbox and Shims** `public/sw.js` Service Worker request isolation, `public/ws_shim.js` host-only cookie enforcement and form tagging, and `public/preview_nav.js` route guards.

## Reporting Abuse and Policy Violations

`phx.page` does not host or store user application content. Live previews run inside each creator's browser and stream peer-to-peer. When a live room or `*.phx.direct` subdomain is used for phishing, malware, impersonation, illegal content, or copyright infringement, operators can suspend the offending identifier at both the edge (`HTTP 451`) and signaling (`HTTP 403` and live WebSocket termination) layers.

- **Abuse Email** [abuse@phx.page](mailto:abuse@phx.page) or [abuse@phx.direct](mailto:abuse@phx.direct)
- **Abuse and Takedown Policy** [https://phx.page/abuse](https://phx.page/abuse) ([https://phx.page/terms#abuse](https://phx.page/terms#abuse))

## Response Expectations and Safe Harbor

- **Acknowledgement** Initial acknowledgement target is within 72 hours for valid security reports and urgent abuse takedown notices.
- **Coordinated Disclosure** Please allow reasonable time to verify and deploy a fix before public disclosure.
- **Good-Faith Research** Good-faith security testing against your own browser workspaces, test rooms, and test clusters is welcome. Do not disrupt other users, degrade signaling infrastructure, perform automated denial-of-service testing, or access data belonging to third parties.
