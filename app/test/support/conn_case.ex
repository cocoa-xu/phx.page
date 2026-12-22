defmodule DemoWeb.ConnCase do
  @moduledoc """
  Test case template for Phoenix controller and LiveView tests.
  """

  use ExUnit.CaseTemplate

  using do
    quote do
      @endpoint DemoWeb.Endpoint

      import Plug.Conn
      import Phoenix.ConnTest
      import Phoenix.LiveViewTest
      import DemoWeb.ConnCase
    end
  end

  setup tags do
    Demo.DataCase.setup_sandbox(tags)
    {:ok, conn: Phoenix.ConnTest.build_conn()}
  end
end
