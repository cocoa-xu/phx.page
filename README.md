# phx.page

Run Elixir, Phoenix LiveView, LiveDebugger, SQLite, PostgreSQL 17, and Expert LSP directly inside a browser tab on WebAssembly Linux, with zero backend compute and optional WebRTC peer-to-peer live preview sharing.

Try it at [https://phx.page](https://phx.page).

![phx.page overview](public/og-image.png)

## Acknowledgments

`phx.page` would not exist without the work of the teams behind the underlying runtime and the Elixir web ecosystem.

- **[Unkernel](https://github.com/pithings/unkernel)** makes running an aarch64 Linux kernel and fast snapshot restore directly inside WebAssembly possible.
- **[Phoenix](https://github.com/phoenixframework/phoenix)** and **[Phoenix LiveView](https://github.com/phoenixframework/phoenix_live_view)** power the web framework, live reloader, and interactive UI model at the center of the workbench.
- **[LiveDebugger](https://github.com/software-mansion/live-debugger)** by Software Mansion gives developers real-time inspection of LiveView processes, assigns, and callbacks inside the browser.
- **[Tidewave](https://github.com/tidewave-ai/tidewave_phoenix)** by Dashbit brings Phoenix-aware MCP tooling directly into the local app runtime.
- **[Expert](https://github.com/elixir-lang/expert)** provides official Elixir language server diagnostics, go-to-definition, and completions inside the editor.

`phx.page` is an independent open-source community project and is not affiliated with or endorsed by Vercel, the Phoenix Framework team, Dashbit, or Software Mansion.

## Why phx.page

Setting up a local Erlang, Elixir, Phoenix, and PostgreSQL environment just to test a LiveView idea, reproduce a bug for an issue tracker, or walk someone through a component takes time. `phx.page` lets you open a browser tab and start editing a real Phoenix app in seconds, while keeping everything local to your browser.

When your prototype turns into a real service, export it as a standard Mix and Phoenix project (with optional `Dockerfile` and `fly.toml` templates) and deploy it on Fly.io or any Elixir host. A browser tab is great for prototyping, teaching, and bug reproductions, not for running production traffic.

## What Runs in the Tab

- **Real aarch64 Linux VM in WebAssembly** running Erlang/OTP 29, Elixir 1.20, Phoenix 1.8, and LiveView 1.2 with pre-warmed Zstd snapshots cached locally.
- **Dockable IDE workbench** with split code editors, TextMate syntax highlighting for `.ex`, `.exs`, and `.heex`, Expert LSP diagnostics and navigation, Hex.pm package search, drag-and-drop file uploads, and an interactive Linux terminal.
- **Live Preview and LiveDebugger** side by side with a local `http://localhost:4000` route bar, element picker, visual annotation overlay, and jump-to-source links.
- **SQLite and PostgreSQL 17** with a built-in database explorer (tables, schema, data browser, and SQL console), per-project isolation, one-click download, and safe reset options.
- **Local browser storage** backed by OPFS for files, Mix caches, and databases, plus optional local source directory mounting on supported browsers.
- **WebRTC P2P Live Share** (`live.phx.page`) that streams your running LiveView directly from your tab over DTLS-encrypted DataChannels. Rooms default to host-approval mode, and the 256-bit invite key stays inside the URL `#key=` fragment so the signaling worker never sees it.
- **Optional BYOK AI panel** supporting OpenAI, Anthropic, Google Gemini, and custom endpoints with Tidewave MCP and headless browser tools. API keys stay strictly in browser RAM for the current session.

## Open Any Repository by URL

You can link directly to a public GitHub repository, GitLab repository, branch, tag, commit, or subdirectory in an umbrella repo.

```text
https://phx.page/?repo=owner/repo
https://phx.page/?repo=owner/repo@v1.0.0
https://phx.page/?repo=owner/repo/tree/main/apps/my_web
```

To add a launch badge to a repository README, use a standard Shields link.

```markdown
[![Open in phx.page](https://img.shields.io/badge/Open_in-phx.page-FD4F00?style=for-the-badge)](https://phx.page/?repo=owner/repo)
```

## Privacy and Zero-Backend Model

All code execution, compilation, database storage, and LiveView rendering happen inside your browser. The Cloudflare Workers in `infra/` only serve static frontend assets, compressed read-only VM images from R2, an allowlisted Hex/Git package mirror, and minimal WebRTC signaling that never receives your `#key=` fragment or application traffic. Every line of both the frontend and the Workers is in this repository so you can audit it or self-host your own instance.

## Local Development

Install Node.js dependencies and start the local development server. You will also need a built `unkernel` checkout (`UNKERNEL_DIR`) and the base EROFS runtime images (`DISTRO_DIR`).

```bash
npm install
npm test
UNKERNEL_DIR=../unkernel DISTRO_DIR=./distros npm run dev
```

To rebuild the vendored CodeMirror and Shiki bundles after editing dependencies, run `npm run build:editor`.

## Running Tests

The repository includes 162 automated unit and integration tests covering the workbench modules, database explorer, WebRTC signaling Durable Object, R2 images and package mirror worker, and cross-origin share viewer worker.

```bash
npm test
```

## Self-Hosting on Cloudflare

The `infra/` directory contains the full Cloudflare Workers and R2 configuration used to run `phx.page`.

- `infra/site` builds and serves the main IDE (`phx.page`) and cross-origin Live Share viewer (`live.phx.page`).
- `infra/images-worker` serves EROFS images, Wasm kernels, preboot snapshots from R2, and the allowlisted Hex/Git package proxy (`images.phx.page`).
- `infra/signal-worker` runs the SQLite-backed Hibernatable Durable Object used for WebRTC room signaling (`signal.phx.page`).

See [infra/README.md](infra/README.md) for deployment commands and R2 upload steps.

## License

Licensed under the [Apache License 2.0](LICENSE). See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for bundled and runtime dependency licenses.
