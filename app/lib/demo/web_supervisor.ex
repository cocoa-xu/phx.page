defmodule Demo.WebSupervisor do
  @moduledoc """
  Supervises PubSub, live presence state, and the HTTP endpoint with `:rest_for_one`
  so a `Demo.PubSub` crash cleanly restarts `Demo.BoardState` and `DemoWeb.Endpoint`,
  while keeping `Demo.Repo` isolated directly under `Demo.Supervisor`.
  """

  use Supervisor

  def start_link(init_arg) do
    Supervisor.start_link(__MODULE__, init_arg, name: __MODULE__)
  end

  @impl true
  def init(_init_arg) do
    children = [
      {Phoenix.PubSub, name: Demo.PubSub},
      Demo.BoardState,
      DemoWeb.Endpoint
    ]

    Supervisor.init(children, strategy: :rest_for_one)
  end
end
