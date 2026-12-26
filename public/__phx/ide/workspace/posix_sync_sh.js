// Shared POSIX-sh workspace sync helpers, symlink-contained path guards,
// deterministic Mix & app source SHA-256 helpers, root-only
// /root/.phx_sync/helpers-<sha256>.sh verify-or-reinstall helper, and safe
// workspace build/file shell snippets.

import {
  OTP_APP_RE,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  encodeUtf8Base64,
  shQuote,
  validateRelativeUploadPath,
} from "./validators.js";

// Shared POSIX-sh exclusion filter + cached-root realpath containment + symlink rejection
// + safe file-to-directory replacement under `set -e` + deterministic Mix SHA helper.
export const WORKSPACE_SYNC_HELPERS_SH = `
is_excluded_rel() {
  _ex_rel="$1"
  case "$_ex_rel" in
    ""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*|*"\\\\"* ) return 0 ;;
  esac
  case "/$_ex_rel/" in
    *"/_build/"*|*"/deps/"*|*"/.git/"*|*"/.expert/"*|*"/.elixir_ls/"*|*"/node_modules/"*|*"/mnt/"*|*"/.opfs_deps/"*|*"/.opfs_build/"*) return 0 ;;
  esac
  _ex_leaf="\${_ex_rel##*/}"
  case "$_ex_leaf" in
    *.db|*.db-wal|*.db-shm|*.db-journal|.phx_project.json|.seed_complete|.DS_Store|*.phx_tmp.*) return 0 ;;
  esac
  return 1
}

_SC_CACHE_K1=""
_SC_CACHE_V1=""
_SC_CACHE_K2=""
_SC_CACHE_V2=""
_SC_CACHE_K3=""
_SC_CACHE_V3=""

resolve_root_realpath() {
  _rr_root="\${1%/}"
  [ -n "$_rr_root" ] || return 1
  if [ -n "$_SC_CACHE_K1" ] && [ "$_rr_root" = "$_SC_CACHE_K1" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V1"
    return 0
  fi
  if [ -n "$_SC_CACHE_K2" ] && [ "$_rr_root" = "$_SC_CACHE_K2" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V2"
    return 0
  fi
  if [ -n "$_SC_CACHE_K3" ] && [ "$_rr_root" = "$_SC_CACHE_K3" ]; then
    _SC_REAL_ROOT="$_SC_CACHE_V3"
    return 0
  fi
  _SC_REAL_ROOT="$(realpath -m -- "$_rr_root" 2>/dev/null)" || return 1
  [ -n "$_SC_REAL_ROOT" ] || return 1
  if [ -z "$_SC_CACHE_K1" ]; then
    _SC_CACHE_K1="$_rr_root"
    _SC_CACHE_V1="$_SC_REAL_ROOT"
  elif [ -z "$_SC_CACHE_K2" ]; then
    _SC_CACHE_K2="$_rr_root"
    _SC_CACHE_V2="$_SC_REAL_ROOT"
  else
    _SC_CACHE_K3="$_rr_root"
    _SC_CACHE_V3="$_SC_REAL_ROOT"
  fi
  return 0
}

is_safe_contained_path() {
  _sc_root="\${1%/}"
  _sc_rel="$2"
  [ -n "$_sc_root" ] || return 1
  if [ -L "$_sc_root" ]; then return 1; fi
  case "$_sc_rel" in
    ""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*|*"\\\\"* ) return 1 ;;
  esac
  resolve_root_realpath "$_sc_root" || return 1
  _sc_cur="$_sc_root"
  _sc_rem="$_sc_rel"
  while [ -n "$_sc_rem" ]; do
    case "$_sc_rem" in
      */*)
        _sc_seg="\${_sc_rem%%/*}"
        _sc_rem="\${_sc_rem#*/}"
        ;;
      *)
        _sc_seg="$_sc_rem"
        _sc_rem=""
        ;;
    esac
    [ -n "$_sc_seg" ] || return 1
    [ "$_sc_seg" != "." ] && [ "$_sc_seg" != ".." ] || return 1
    _sc_cur="$_sc_cur/$_sc_seg"
    if [ -L "$_sc_cur" ]; then
      return 1
    fi
  done
  case "$_SC_REAL_ROOT/$_sc_rel" in
    "$_SC_REAL_ROOT"/*) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_dir_replacing_files() {
  _ed_root="\${1%/}"
  _ed_rel="$2"
  if [ -z "$_ed_rel" ] || [ "$_ed_rel" = "." ]; then
    return 0
  fi
  if is_excluded_rel "$_ed_rel"; then return 1; fi
  if ! is_safe_contained_path "$_ed_root" "$_ed_rel"; then return 1; fi
  if [ -d "$_ed_root/$_ed_rel" ] && [ ! -L "$_ed_root/$_ed_rel" ]; then
    return 0
  fi
  _ed_cur="$_ed_root"
  _ed_rem="$_ed_rel"
  while [ -n "$_ed_rem" ]; do
    case "$_ed_rem" in
      */*)
        _ed_seg="\${_ed_rem%%/*}"
        _ed_rem="\${_ed_rem#*/}"
        ;;
      *)
        _ed_seg="$_ed_rem"
        _ed_rem=""
        ;;
    esac
    [ -n "$_ed_seg" ] || return 1
    [ "$_ed_seg" != "." ] && [ "$_ed_seg" != ".." ] || return 1
    _ed_cur="$_ed_cur/$_ed_seg"
    if [ -e "$_ed_cur" ] || [ -L "$_ed_cur" ]; then
      if [ ! -d "$_ed_cur" ] || [ -L "$_ed_cur" ]; then
        rm -f -- "$_ed_cur"
      fi
    fi
    if [ ! -d "$_ed_cur" ]; then
      mkdir -p -- "$_ed_cur"
    fi
  done
  return 0
}

list_project_files() {
  _lf_base="$1"
  (
    cd "$_lf_base" || exit 1
    find -P . \\
      \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".expert" -o -name ".elixir_ls" -o -name "node_modules" -o -name "mnt" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune \\
      -o \\( -type f ! -name "*.db" ! -name "*.db-wal" ! -name "*.db-shm" ! -name "*.db-journal" ! -name ".phx_project.json" ! -name ".seed_complete" ! -name ".DS_Store" ! -name "*.phx_tmp.*" -print \\)
  )
}

list_project_dirs() {
  _ld_base="$1"
  (
    cd "$_ld_base" || exit 1
    find -P . -mindepth 1 \\
      \\( -name "_build" -o -name "deps" -o -name ".git" -o -name ".expert" -o -name ".elixir_ls" -o -name "node_modules" -o -name "mnt" -o -name ".opfs_deps" -o -name ".opfs_build" \\) -prune \\
      -o \\( -type d -print \\)
  )
}

list_project_dirs_depth() {
  list_project_dirs "$1" | LC_ALL=C sort -r
}

copy_file_atomic_safe() {
  _cp_src_root="$1"
  _cp_dst_root="$2"
  _cp_rel="$3"
  if is_excluded_rel "$_cp_rel"; then return 1; fi
  if ! is_safe_contained_path "$_cp_src_root" "$_cp_rel"; then return 1; fi
  if ! is_safe_contained_path "$_cp_dst_root" "$_cp_rel"; then return 1; fi
  _cp_src="$_cp_src_root/$_cp_rel"
  _cp_dst="$_cp_dst_root/$_cp_rel"
  if [ ! -e "$_cp_src" ] && [ ! -L "$_cp_src" ]; then return 0; fi
  [ -f "$_cp_src" ] && [ ! -L "$_cp_src" ] || return 1
  if [ -L "$_cp_dst" ]; then return 1; fi
  if [ -d "$_cp_dst" ]; then rm -rf -- "$_cp_dst"; fi
  case "$_cp_rel" in
    */*)
      ensure_dir_replacing_files "$_cp_dst_root" "\${_cp_rel%/*}" || return 1
      ;;
  esac
  _cp_tmp="$_cp_dst.phx_tmp.$$"
  if [ -L "$_cp_tmp" ] || [ ! -d "$_cp_tmp" ]; then
    rm -f -- "$_cp_tmp" || return 1
  else
    return 1
  fi
  if ! cp -- "$_cp_src" "$_cp_tmp"; then
    rm -f -- "$_cp_tmp"
    if [ ! -e "$_cp_src" ] && [ ! -L "$_cp_src" ]; then return 0; fi
    return 1
  fi
  if ! mv -f -- "$_cp_tmp" "$_cp_dst"; then
    rm -f -- "$_cp_tmp"
    return 1
  fi
}

mix_exs_hot_equiv() {
  _me_a="$1"
  _me_b="$2"
  [ -f "$_me_a" ] && [ ! -L "$_me_a" ] && [ -f "$_me_b" ] && [ ! -L "$_me_b" ] || return 1
  if cmp -s "$_me_a" "$_me_b"; then
    return 0
  fi
  _me_ta="$(umask 077 && mktemp /tmp/phx_mix_eq_a.XXXXXX)" || return 1
  _me_tb="$(umask 077 && mktemp /tmp/phx_mix_eq_b.XXXXXX)" || { rm -f -- "$_me_ta"; return 1; }
  _me_rc=1
  if sed '/^[[:space:]]*consolidate_protocols:[[:space:]]*Mix\\.env()[[:space:]]*!=[[:space:]]*:dev,\\{0,1\\}[[:space:]]*$/d' "$_me_a" > "$_me_ta" \\
    && sed '/^[[:space:]]*consolidate_protocols:[[:space:]]*Mix\\.env()[[:space:]]*!=[[:space:]]*:dev,\\{0,1\\}[[:space:]]*$/d' "$_me_b" > "$_me_tb" \\
    && [ -s "$_me_ta" ] && cmp -s "$_me_ta" "$_me_tb"; then
    _me_rc=0
  fi
  rm -f -- "$_me_ta" "$_me_tb"
  return "$_me_rc"
}

compute_mix_sha() {
  _cms_dir="$1"
  [ -f "$_cms_dir/mix.exs" ] && [ ! -L "$_cms_dir/mix.exs" ] || return 1
  if command -v sha256sum >/dev/null 2>&1; then
    (
      cd "$_cms_dir" || exit 1
      if [ -f mix.lock ] && [ ! -L mix.lock ]; then
        sha256sum -- mix.exs mix.lock
      else
        sha256sum -- mix.exs
      fi
    ) | sha256sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    (
      cd "$_cms_dir" || exit 1
      if [ -f mix.lock ] && [ ! -L mix.lock ]; then
        shasum -a 256 -- mix.exs mix.lock
      else
        shasum -a 256 -- mix.exs
      fi
    ) | shasum -a 256 | cut -d' ' -f1
  else
    return 1
  fi
}

compute_app_src_sha() {
  _cas_dir="$1"
  _cas_engine="\${2:-sqlite}"
  [ -d "$_cas_dir" ] && [ ! -L "$_cas_dir" ] || return 1
  [ -f "$_cas_dir/mix.exs" ] && [ ! -L "$_cas_dir/mix.exs" ] || return 1
  _cas_hash_file() {
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -- "$1"
    elif command -v shasum >/dev/null 2>&1; then
      shasum -a 256 -- "$1"
    else
      return 1
    fi
  }
  _cas_tmp="$(umask 077 && mktemp /tmp/phx_app_sha.XXXXXX)" || return 1
  _cas_has_z=0
  if printf '' | LC_ALL=C sort -z >/dev/null 2>&1; then
    _cas_has_z=1
  fi
  _cas_rc=0
  (
    set -e
    cd "$_cas_dir"
    printf 'engine=%s\\n' "$_cas_engine"
    for _rt_f in /opt/livemd/elixir/lib/elixir/ebin/elixir.app /opt/livemd/erlang/releases/start_erl.data; do
      if [ -f "$_rt_f" ] && [ ! -L "$_rt_f" ]; then
        _cas_hash_file "$_rt_f"
      fi
    done
    if [ -f /opt/phx/app/mix.lock ] && [ ! -L /opt/phx/app/mix.lock ]; then
      _cas_hash_file /opt/phx/app/mix.lock
    elif [ -f /opt/phx/app/mix.exs ] && [ ! -L /opt/phx/app/mix.exs ]; then
      _cas_hash_file /opt/phx/app/mix.exs
    fi
    for _f in mix.exs mix.lock; do
      if [ -f "$_f" ] && [ ! -L "$_f" ]; then
        _cas_hash_file "$_f"
      fi
    done
    for _root in config lib; do
      if [ -d "$_root" ] && [ ! -L "$_root" ]; then
        if [ "$_cas_has_z" = "1" ]; then
          if command -v sha256sum >/dev/null 2>&1; then
            find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --
          else
            find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) -print0 | LC_ALL=C sort -z | xargs -0 -r shasum -a 256 --
          fi
        else
          find -P "$_root" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" -o -name "*.eex" -o -name "*.leex" -o -name "*.erl" -o -name "*.hrl" \\) | LC_ALL=C sort | while IFS= read -r _p; do
            [ -f "$_p" ] && [ ! -L "$_p" ] && _cas_hash_file "$_p"
          done
        fi
      fi
    done
  ) > "$_cas_tmp" || _cas_rc=$?
  if [ "$_cas_rc" -ne 0 ] || [ ! -s "$_cas_tmp" ]; then
    rm -f -- "$_cas_tmp"
    return 1
  fi
  _cas_out="$(_cas_hash_file "$_cas_tmp" | cut -d' ' -f1)" || { rm -f -- "$_cas_tmp"; return 1; }
  rm -f -- "$_cas_tmp"
  [ -n "$_cas_out" ] || return 1
  printf '%s\\n' "$_cas_out"
}
`;

// Pure-JS synchronous FIPS 180-4 SHA-256 over UTF-8 text (zero Node builtins, zero top-level IO).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256HexUtf8(text) {
  const src = new TextEncoder().encode(String(text));
  const bitLen = src.length * 8;
  const paddedLen = Math.ceil((src.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(src);
  buf[src.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, "0"))
    .join("");
}

export const SYNC_HELPERS_DIR = "/root/.phx_sync";
export const WORKSPACE_SYNC_HELPERS_SHA256 = sha256HexUtf8(WORKSPACE_SYNC_HELPERS_SH);
export const WORKSPACE_SYNC_HELPERS_PATH = `${SYNC_HELPERS_DIR}/helpers-${WORKSPACE_SYNC_HELPERS_SHA256}.sh`;

/**
 * Generates a root-only POSIX sh script that verifies
 * `/root/.phx_sync/helpers-<sha256>.sh` against `WORKSPACE_SYNC_HELPERS_SHA256`
 * (refusing symlinks and non-root execution) and atomically reinstalls it via
 * `umask 077`, `set -C`, and `chmod 600` whenever missing or tampered.
 */
export function buildVerifyOrInstallSyncHelpersSh() {
  const b64 = encodeUtf8Base64(WORKSPACE_SYNC_HELPERS_SH);
  const sha = WORKSPACE_SYNC_HELPERS_SHA256;
  const dir = SYNC_HELPERS_DIR;
  const target = WORKSPACE_SYNC_HELPERS_PATH;
  return `
set -e
if [ "$(id -u)" != "0" ]; then
  echo "Root privileges required for ${dir}" >&2
  exit 1
fi
if [ -L /root ] || [ ! -d /root ] || [ -L ${shQuote(dir)} ]; then
  echo "Refusing symlinked sync helpers root directory" >&2
  exit 1
fi
umask 077
mkdir -p -- ${shQuote(dir)}
chmod 700 -- ${shQuote(dir)}
_sh_hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -- "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -- "$1" | cut -d' ' -f1
  else
    return 1
  fi
}
_TARGET=${shQuote(target)}
_WANT_SHA=${shQuote(sha)}
_VERIFIED=0
if [ -f "$_TARGET" ] && [ ! -L "$_TARGET" ]; then
  _CUR_SHA="$(_sh_hash_file "$_TARGET" 2>/dev/null || true)"
  if [ "$_CUR_SHA" = "$_WANT_SHA" ]; then
    chmod 600 -- "$_TARGET"
    _VERIFIED=1
  fi
fi
if [ "$_VERIFIED" != "1" ]; then
  if [ -L "$_TARGET" ] || [ -d "$_TARGET" ]; then
    rm -rf -- "$_TARGET"
  fi
  _TMP="$(mktemp ${shQuote(`${dir}/.helpers.tmp.XXXXXX`)})"
  trap 'rm -f -- "$_TMP"' EXIT
  rm -f -- "$_TMP"
  (set -C; printf '%s' ${shQuote(b64)} | base64 -d > "$_TMP")
  chmod 600 -- "$_TMP"
  _NEW_SHA="$(_sh_hash_file "$_TMP" 2>/dev/null || true)"
  if [ "$_NEW_SHA" != "$_WANT_SHA" ]; then
    rm -f -- "$_TMP"
    echo "Sync helpers SHA-256 verification failed" >&2
    exit 1
  fi
  mv -f -- "$_TMP" "$_TARGET"
  trap - EXIT
fi
for _old in ${shQuote(dir)}/helpers-*.sh; do
  [ -e "$_old" ] || [ -L "$_old" ] || continue
  if [ "$_old" != "$_TARGET" ]; then
    rm -f -- "$_old" 2>/dev/null || true
  fi
done
echo "SYNC_HELPERS_OK=1"
`;
}

export async function ensureSyncHelpersInstalled(runExec) {
  const res = await runExec(buildVerifyOrInstallSyncHelpersSh(), "ensureSyncHelpersInstalled");
  const ok = Boolean(res && res.code === 0 && String(res.stdout || "").includes("SYNC_HELPERS_OK=1"));
  if (!ok) {
    throw new Error(res?.stderr || "Failed to verify or install /root/.phx_sync helpers");
  }
  return {
    ok: true,
    path: WORKSPACE_SYNC_HELPERS_PATH,
    sha256: WORKSPACE_SYNC_HELPERS_SHA256,
  };
}

export function buildSafeSqliteLinkScript(targetSqlitePath) {
  return `
      set -e
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      SQLITE_DB=${shQuote(targetSqlitePath)}
      mkdir -p ${shQuote(SQLITE_DIR)}
      if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
        echo "Refusing to replace directory demo_dev.db with SQLite symlink" >&2
        exit 1
      fi
      if [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
        if [ ! -f "$SQLITE_DB" ]; then
          if command -v sqlite3 >/dev/null 2>&1; then
            sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
          fi
          cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
        fi
        rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
      fi
      ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
    `;
}

export function buildSafeClearAppBuildSh(otpApp, { touchSources = false } = {}) {
  if (typeof otpApp !== "string" || !OTP_APP_RE.test(otpApp)) {
    throw new Error("Invalid OTP application name");
  }
  const buildRel = `_build/dev/lib/${otpApp}`;
  const buildAbs = `${WORKSPACE_APP_DIR}/${buildRel}`;
  const touchCmd = touchSources
    ? `\n      find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" \\) -exec touch {} + 2>/dev/null || true`
    : "";
  return `
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" ${shQuote(buildRel)} && [ ! -L ${shQuote(buildAbs)} ]; then
        rm -rf ${otpApp === "demo" ? `${WORKSPACE_APP_DIR}/_build/dev/lib/demo` : shQuote(buildAbs)}
      fi${touchCmd}
    `;
}

export function buildSafeClearConsolidatedSh() {
  return `
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" "_build/dev/consolidated" && [ ! -L "$WORKSPACE_APP/_build/dev/consolidated" ]; then
        rm -rf -- "$WORKSPACE_APP/_build/dev/consolidated"
      fi
    `;
}

export function buildResetDriftedBaseDepsSh() {
  return `
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ] && [ -d /opt/phx/app/deps ] && [ ! -L /opt/phx/app/deps ]; then
        _deps_reset=0
        for _cur_dep in "$WORKSPACE_APP"/deps/*; do
          [ -d "$_cur_dep" ] && [ ! -L "$_cur_dep" ] || continue
          _dname="$(basename -- "$_cur_dep")"
          _base_dep="/opt/phx/app/deps/$_dname"
          [ -d "$_base_dep" ] && [ ! -L "$_base_dep" ] || continue
          _drifted=0
          if [ -f "$_base_dep/.hex" ] && [ ! -L "$_base_dep/.hex" ]; then
            if [ ! -f "$_cur_dep/.hex" ] || [ -L "$_cur_dep/.hex" ] || ! cmp -s "$_cur_dep/.hex" "$_base_dep/.hex"; then
              _drifted=1
            fi
          elif [ -f "$_cur_dep/.hex" ]; then
            _drifted=1
          fi
          if [ "$_drifted" = "1" ]; then
            rm -rf -- "$_cur_dep"
            cp -a -- "$_base_dep" "$_cur_dep"
            if [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib/$_dname" ]; then
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_dname"
              if [ -d "/opt/phx/app/_build/dev/lib/$_dname" ] && [ ! -L "/opt/phx/app/_build/dev/lib/$_dname" ]; then
                cp -a -- "/opt/phx/app/_build/dev/lib/$_dname" "$WORKSPACE_APP/_build/dev/lib/$_dname"
              fi
            fi
            _deps_reset=1
          fi
        done
        if [ "$_deps_reset" = "1" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev/consolidated" ]; then
          rm -rf -- "$WORKSPACE_APP/_build/dev/consolidated"
        fi
      fi
    `;
}

export async function writeWorkspaceTextFileAtomic(
  runExec,
  relPath,
  content,
  opName = "writeWorkspaceTextFileAtomic"
) {
  const check = validateRelativeUploadPath(relPath);
  if (!check.ok) {
    throw new Error(`Invalid workspace write path (${check.reason || relPath})`);
  }
  const cleanRel = check.path;
  const absPath = `${WORKSPACE_APP_DIR}/${cleanRel}`;
  const b64 = encodeUtf8Base64(content);
  const parent = absPath.slice(0, absPath.lastIndexOf("/")) || WORKSPACE_APP_DIR;
  const tmpPath = `${absPath}.phx_tmp.${Date.now()}_${Math.floor(Math.random() * 100000)}`;
  const res = await runExec(
    `set -e
WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
${WORKSPACE_SYNC_HELPERS_SH}
if ! is_safe_contained_path "$WORKSPACE_APP" ${shQuote(cleanRel)}; then
  echo "Refusing unsafe or symlinked workspace write path" >&2
  exit 1
fi
if [ -L ${shQuote(absPath)} ] || [ -d ${shQuote(absPath)} ]; then
  echo "Refusing to overwrite symlink or directory in workspace" >&2
  exit 1
fi
mkdir -p ${shQuote(parent)}
printf '%s' ${shQuote(b64)} | base64 -d > ${shQuote(tmpPath)} && mv -f -- ${shQuote(tmpPath)} ${shQuote(absPath)} || { rm -f -- ${shQuote(tmpPath)}; exit 1; }`,
    opName
  );
  if (res.code !== 0) {
    throw new Error(res.stderr || `Failed to write ${cleanRel}`);
  }
}
