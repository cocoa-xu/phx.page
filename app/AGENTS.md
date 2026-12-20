# AGENTS.md

This project runs Phoenix 1.8.19, Phoenix LiveView 1.2, Ecto SQLite3, LiveDebugger, Tidewave MCP, and ReqLLM.

## Conventions
- Prefer `~H"""..."""` HEEx templates with Tailwind v4 utility classes.
- Keep `DemoWeb.Layouts` explicit and semantic; use LiveComponents (`DemoWeb.TaskCardComponent`) for interactive repeated items.
- Use `Demo.Tasks` context functions for SQLite database access (`Demo.Repo` with `Ecto.Adapters.SQLite3`).
- Prefer Tidewave MCP tools (`project_eval`, `execute_sql_query`, `get_docs`, `get_logs`, `get_source_location`) and LiveDebugger runtime inspection (`live_debugger_*`) before guessing runtime state.
- For package documentation, HexDocs serves clean Markdown via `https://hexdocs.pm/<package>/llms.txt`.
