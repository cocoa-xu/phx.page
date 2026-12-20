# Security Policy

## Architecture and Threat Model

`phx.page` runs the entire Elixir, Phoenix LiveView, SQLite, PostgreSQL 17, LiveDebugger, and Expert LSP environment inside a local WebAssembly Linux sandbox in your browser tab. There is no application backend, no user account database, and no analytics or telemetry.

Key isolation boundaries include the following properties.

- Your source files, Mix caches, and databases live locally inside your browser Origin Private File System (OPFS) or an explicitly selected local source folder.
- Optional BYOK AI provider keys are stored in memory for the current session only and are never written to OPFS, `localStorage`, or any server controlled by `phx.page`.
- Live Share (`live.phx.page`) streams previews peer-to-peer over DTLS-encrypted WebRTC DataChannels. The 256-bit room key stays inside the URL `#key=` fragment and is never transmitted to the Cloudflare signaling worker.
- Guest access defaults to host approval mode. Guests prove knowledge of the room secret with a zero-knowledge knock digest before taking a room slot or receiving ICE/TURN credentials.
- Preboot VM snapshots mix fresh browser CSPRNG entropy into `/dev/urandom` and rotate the default `secret_key_base` and BEAM `:rand` state on every session boot.

## Reporting a Vulnerability

If you find a security issue in `phx.page` (for example in the Service Worker isolation, WebRTC signaling worker, package proxy allowlist, or cross-origin share viewer), please open a private security advisory on GitHub at https://github.com/cocoa-xu/phx.page/security/advisories/new rather than posting exploit details in a public issue.
