defmodule DemoWeb.Router do
  use DemoWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :ensure_reaction_actor
    plug :fetch_live_flash
    plug :put_root_layout, html: {DemoWeb.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
  end

  scope "/", DemoWeb do
    pipe_through :browser

    live "/", HomeLive, :index
  end

  defp ensure_reaction_actor(conn, _opts) do
    if get_session(conn, :reaction_actor) do
      conn
    else
      put_session(conn, :reaction_actor, Ecto.UUID.generate())
    end
  end
end
