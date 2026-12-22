import Config

config :demo,
  ecto_repos: [Demo.Repo]

config :demo, DemoWeb.Endpoint,
  url: [host: "127.0.0.1"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: DemoWeb.ErrorHTML, json: DemoWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Demo.PubSub,
  live_view: [signing_salt: "phx_browser_poc_salt"]

config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

config :phoenix, :json_library, Jason

env_config = Path.expand("#{config_env()}.exs", __DIR__)
if File.exists?(env_config), do: import_config("#{config_env()}.exs")
