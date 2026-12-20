alias Demo.Tasks

if Tasks.list_tasks() == [] do
  Tasks.create_task(%{title: "Annotate this card and ask AI to restyle it", status: "todo", priority: "high"})
  Tasks.create_task(%{title: "Inspect LiveView assigns in LiveDebugger", status: "doing", priority: "normal"})
  Tasks.create_task(%{title: "Query SQLite live via Tidewave MCP", status: "done", priority: "low"})
end
