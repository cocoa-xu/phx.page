import Config

config :demo, Demo.Repo,
  database: Path.expand("../demo_test.db", __DIR__),
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: 5

config :demo, DemoWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "phx_browser_poc_test_secret_key_base_0123456789abcdef0123456789abcdef",
  server: false

config :logger, level: :warning

config :phoenix, :plug_init_mode, :runtime
