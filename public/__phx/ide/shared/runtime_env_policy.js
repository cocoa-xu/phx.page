// ============================================================================
// Canonical Reserved Runtime Environment Variable Denylist Policy
// ============================================================================
// Single source of truth shared across workspace_db.js, env_panel.js, and
// cluster slot env sanitization. Blocks runtime/loader/BEAM/Postgres/shell
// injection variables from ever being overwritten by user or cluster env maps.

export const RESERVED_RUNTIME_ENV_PREFIXES = Object.freeze([
  "LD_",
  "ERL_",
  "ELIXIR_",
  "MIX_",
  "HEX_",
  "REBAR_",
  "POSTGRES_",
  "OPENSSL_",
  "BASH_",
  "SSL_",
  "PHX_",
  "RELEASE_",
  "PG",
]);

export const RESERVED_RUNTIME_ENV_EXACT = Object.freeze(
  new Set([
    "PATH",
    "HOME",
    "SHELL",
    "USER",
    "IFS",
    "ENV",
    "PROMPT_COMMAND",
    "DATABASE_URL",
    "CLUSTER_SLOT",
    "NODE_OPTIONS",
    "BINDIR",
    "ROOTDIR",
    "EMU",
    "PROGNAME",
    "GCONV_PATH",
    "HOSTALIASES",
    "TMPDIR",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "PS0",
    "PS1",
    "PS2",
    "PS4",
    "ZDOTDIR",
    "FPATH",
    "MAIL",
    "MAILPATH",
    "TERM",
    "GLIBC_TUNABLES",
    "SSLKEYLOGFILE",
    "HEART_COMMAND",
  ])
);

export const RESERVED_ENV_KEYS = Object.freeze(
  new Set([
    ...RESERVED_RUNTIME_ENV_EXACT,
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "ERL_FLAGS",
    "ERL_AFLAGS",
    "ERL_ZFLAGS",
    "ERL_LIBS",
    "ERL_COMPILER_OPTIONS",
    "ELIXIR_ERL_OPTIONS",
    "ELIXIR_EDITOR",
    "MIX_ENV",
    "MIX_HOME",
    "HEX_HOME",
    "HEX_MIRROR",
    "BASH_ENV",
    "PHX_DB_PATH",
    "PGHOST",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PHX_PG_DATABASE",
    "POSTGRES_HOST",
    "POSTGRES_PORT",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "SSL_CERT_FILE",
    "PHX_SECRET_KEY_BASE",
  ])
);

export function isReservedRuntimeEnvKey(key) {
  if (typeof key !== "string") return true;
  const upper = key.trim().toUpperCase();
  if (!upper) return true;
  if (RESERVED_RUNTIME_ENV_EXACT.has(upper)) return true;
  for (const prefix of RESERVED_RUNTIME_ENV_PREFIXES) {
    if (upper.startsWith(prefix)) return true;
  }
  return false;
}
