import Config

config :demo, Demo.Repo,
  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),
  pool_size: 5,
  stacktrace: true,
  show_sensitive_data_on_connection_error: true

config :demo, DemoWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4000],
  check_origin: false,
  code_reloader: true,
  debug_errors: true,
  secret_key_base:
    System.get_env("PHX_SECRET_KEY_BASE") ||
      "phx_browser_poc_dev_secret_key_base_0123456789abcdef0123456789abcdef",
  watchers: [],
  live_reload: [
    dirs: ["lib", "priv/static"],
    patterns: [
      ~r"priv/static/(?!uploads/).*(js|css|png|jpeg|jpg|gif|svg)$",
      ~r"lib/demo_web/(?:controllers|live|components|router)/?.*\.(ex|heex)$"
    ]
  ]

config :phoenix, :stacktrace_depth, 20
config :phoenix, :plug_init_mode, :runtime

config :phoenix_live_view,
  debug_heex_annotations: true,
  debug_attributes: true,
  enable_expensive_runtime_checks: true

config :live_debugger,
  ip: {127, 0, 0, 1},
  port: 4007,
  secret_key_base: "live_debugger_browser_poc_secret_key_base_0123456789abcdef0123456789",
  signing_salt: "ld_poc_salt",
  browser_features?: false,
  update_checks?: false,
  api_module: Demo.FastLiveDebuggerModuleAPI,
  tracer_max_heap_size: 0.25,
  trace_handler_max_heap_size: 0.25
