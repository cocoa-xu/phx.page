alias Demo.Tasks

case Tasks.list_tasks() do
  [] ->
    for attrs <- [
          %{title: "Annotate this card and ask AI to restyle it", status: "todo", priority: "high"},
          %{title: "Inspect LiveView assigns in LiveDebugger", status: "doing", priority: "normal"},
          %{title: "Query SQLite live via Tidewave MCP", status: "done", priority: "low"}
        ] do
      {:ok, _task} = Tasks.create_task(attrs)
    end

  tasks when is_list(tasks) ->
    :ok

  {:error, reason} ->
    raise "Failed to seed Demo.Tasks (#{inspect(reason)})"
end
