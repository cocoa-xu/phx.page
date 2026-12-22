// PostgreSQL 17 & SQLite database status inspection, NUL-safe Ecto.Repo
// workspace config probing, snippet generation, and per-project DB name
// collision scanning.

import {
  buildPostgresDevExsSnippet,
  buildSqliteDevExsSnippet,
  detectWorkspaceDbConfig,
} from "../elixir/config_patcher.js";
import { WORKSPACE_SYNC_HELPERS_SH } from "./posix_sync_sh.js";
import {
  MAX_INSPECT_FILE_BYTES,
  MAX_REPO_CANDIDATES,
  OPFS_DATA_DIR,
  POSTGRES_DEVICE,
  POSTGRES_MOUNT_DIR,
  PROJECTS_ROOT,
  SLUG_RE,
  WORKSPACE_APP_DIR,
  decodeBase64ToBytes,
  isAllowedPostgresDbName,
  sanitizeSlug,
  shQuote,
  slugToDbName,
  validatePostgresDbName,
  validateRelativeUploadPath,
} from "./validators.js";

export function createPgInspector(ctx) {
  async function getOtherProjectClaimedDbNames(excludeSlug) {
    if (!ctx.state.opfsMounted) return new Set();
    const MAX_PROJECT_META_BYTES = 16384;
    let res;
    try {
      res = await ctx.runExec(
        `
        set -e
        ROOT=${shQuote(PROJECTS_ROOT)}
        if [ -L "$ROOT" ]; then
          echo "Projects root is a symlink" >&2
          exit 1
        fi
        if [ -d "$ROOT" ]; then
          for _p in "$ROOT"/*; do
            if [ ! -d "$_p" ] || [ -L "$_p" ]; then
              continue
            fi
            _slug="$(basename -- "$_p")"
            printf 'PROJ_SLUG=%s\\n' "$_slug"
            _meta="$_p/.phx_project.json"
            if [ -f "$_meta" ] && [ ! -L "$_meta" ]; then
              _sz="$(stat -c "%s" "$_meta" 2>/dev/null || stat -f "%z" "$_meta" 2>/dev/null || wc -c < "$_meta" 2>/dev/null | tr -d " \\t\\r\\n")"
              case "$_sz" in
                ""|*[!0-9]*) continue ;;
              esac
              if [ "$_sz" -le ${MAX_PROJECT_META_BYTES} ]; then
                printf 'PROJ_META=%s:' "$_slug"
                base64 < "$_meta" | tr -d '\\n\\r'
                printf '\\n'
              fi
            fi
          done
        fi
      `,
        "listProjectClaimedDbNames"
      );
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      return null;
    }
    if (!res || res.code !== 0) {
      return null;
    }
    const out = new Set();
    const cleanExclude = sanitizeSlug(excludeSlug);
    const decoder = new TextDecoder("utf-8", { fatal: false });
    for (const rawLine of String(res.stdout || "").split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;
      if (line.startsWith("PROJ_SLUG=")) {
        const s = line.slice("PROJ_SLUG=".length).trim();
        if (!s || !SLUG_RE.test(s) || s === cleanExclude) continue;
        out.add(`${slugToDbName(s)}_dev`);
      } else if (line.startsWith("PROJ_META=")) {
        const rest = line.slice("PROJ_META=".length);
        const sepIdx = rest.indexOf(":");
        if (sepIdx <= 0) continue;
        const s = rest.slice(0, sepIdx).trim();
        const b64 = rest.slice(sepIdx + 1).trim();
        if (!s || !SLUG_RE.test(s) || s === cleanExclude || !b64) continue;
        try {
          const bytes = decodeBase64ToBytes(b64);
          if (bytes.byteLength > MAX_PROJECT_META_BYTES) continue;
          const parsed = JSON.parse(decoder.decode(bytes));
          if (parsed && typeof parsed === "object") {
            if (isAllowedPostgresDbName(parsed.customDbName)) {
              out.add(validatePostgresDbName(parsed.customDbName));
            }
            if (isAllowedPostgresDbName(parsed.savedPgDbName)) {
              out.add(validatePostgresDbName(parsed.savedPgDbName));
            }
          }
        } catch {}
      }
    }
    return out;
  }

  async function _inspectDatabaseInternal() {
    ctx.assertNotDisposed("inspectDatabase");
    const activeProject = ctx.state.activeProject;
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(ctx.getDbName(activeProject));
    const sqlitePath = ctx.getSqlitePath(activeProject);

    const res = await ctx.runExec(
      `
      OPFS_MOUNTED=0
      if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null; then
        OPFS_MOUNTED=1
      fi
      PG_AVAIL=0
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] || [ -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ] || [ -b ${POSTGRES_DEVICE} ]; then
        PG_AVAIL=1
      fi
      PG_RUN=0
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_isready ] && ${POSTGRES_MOUNT_DIR}/bin/pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
        PG_RUN=1
      fi
      EXISTS=0
      SIZE=0
      if [ ${shQuote(engine)} = "sqlite" ]; then
        TARGET=${shQuote(sqlitePath)}
        if [ -f "$TARGET" ]; then
          EXISTS=1
          SIZE="$(stat -c '%s' "$TARGET" 2>/dev/null || echo 0)"
        elif [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
          EXISTS=1
          SIZE="$(stat -L -c '%s' ${WORKSPACE_APP_DIR}/demo_dev.db 2>/dev/null || echo 0)"
        fi
      else
        TARGET_DB=${shQuote(dbName)}
        if [ "$PG_RUN" = "1" ] && [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
          HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" -tA 2>/dev/null | tr -d '[:space:]')"
          if [ "$HAS" = "1" ]; then
            EXISTS=1
            SIZE="$(${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -d "$TARGET_DB" -tAc "SELECT pg_database_size(current_database())" 2>/dev/null | tr -d '[:space:]')"
            [ -z "$SIZE" ] && SIZE=0
          fi
        fi
      fi
      echo "OPFS_MOUNTED=$OPFS_MOUNTED"
      echo "PG_AVAIL=$PG_AVAIL"
      echo "PG_RUN=$PG_RUN"
      echo "EXISTS=$EXISTS"
      echo "SIZE=$SIZE"
    `,
      "inspectDatabase"
    );

    const out = res.stdout || "";
    const pick = (k) => {
      const m = new RegExp(`^${k}=(.*)$`, "m").exec(out);
      return m ? m[1].trim() : "";
    };

    const rawOpfsMounted = pick("OPFS_MOUNTED");
    if (rawOpfsMounted === "1" || rawOpfsMounted === "0") {
      ctx.state.opfsMounted = Boolean(rawOpfsMounted === "1" && ctx.checkDataDiskPersistent());
    } else if (!ctx.checkDataDiskPersistent()) {
      ctx.state.opfsMounted = false;
    }
    const postgresRunning = pick("PG_RUN") === "1";
    if (ctx.state.manualPostgresMode && !postgresRunning) {
      ctx.state.manualPostgresMode = false;
    }

    if (ctx.state.remoteClusterPg) {
      const remote = ctx.state.remoteClusterPg;
      const info = {
        engine: "postgres",
        dbName: remote.dbName,
        pathOrHost: `postgres://postgres@${remote.host}:${remote.port}/${remote.dbName}`,
        sizeBytes: 0,
        exists: true,
        postgresRunning: true,
        postgresAvailable: pick("PG_AVAIL") === "1",
        opfsMounted: ctx.state.opfsMounted,
        manualPostgresMode: false,
        remoteClusterPg: { ...remote },
      };
      ctx.emitDbChange(info);
      return info;
    }

    const info = {
      engine,
      dbName,
      pathOrHost:
        engine === "postgres"
          ? `postgres://postgres@127.0.0.1:5432/${dbName}`
          : sqlitePath,
      sizeBytes: Number(pick("SIZE")) || 0,
      exists: pick("EXISTS") === "1",
      postgresRunning,
      postgresAvailable: pick("PG_AVAIL") === "1",
      opfsMounted: ctx.state.opfsMounted,
      manualPostgresMode: ctx.state.manualPostgresMode,
      remoteClusterPg: null,
    };

    ctx.emitDbChange(info);
    return info;
  }

  async function _inspectProjectRepoInternal() {
    ctx.assertNotDisposed("inspectProjectRepo");
    const res = await ctx.runExec(
      `
      MAX_BYTES=${MAX_INSPECT_FILE_BYTES}
      MAX_REPOS=${MAX_REPO_CANDIDATES}
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      get_file_size_bytes() {
        _gsz="$(stat -c '%s' "$1" 2>/dev/null || stat -f '%z' "$1" 2>/dev/null || wc -c < "$1" 2>/dev/null | tr -d '[:space:]')"
        case "$_gsz" in
          ''|*[!0-9]*) return 1 ;;
        esac
        printf '%s' "$_gsz"
      }
      emit_ws_file_b64() {
        _ew_key="$1"
        _ew_rel="$2"
        is_safe_contained_path "$WORKSPACE_APP" "$_ew_rel" || return 0
        _ew_abs="$WORKSPACE_APP/$_ew_rel"
        [ -f "$_ew_abs" ] && [ ! -L "$_ew_abs" ] || return 0
        _ew_sz="$(get_file_size_bytes "$_ew_abs")" || return 0
        [ "$_ew_sz" -le "$MAX_BYTES" ] || return 0
        printf '%s=' "$_ew_key"
        base64 < "$_ew_abs" | tr -d '\\n\\r'
        printf '\\n'
      }
      cd "$WORKSPACE_APP" 2>/dev/null || exit 0
      [ ! -L "$WORKSPACE_APP" ] || exit 0
      resolve_root_realpath "$WORKSPACE_APP" || exit 0
      emit_ws_file_b64 "MIX_EXS_B64" "mix.exs"
      if [ -d "$WORKSPACE_APP/config" ] && [ ! -L "$WORKSPACE_APP/config" ]; then
        emit_ws_file_b64 "DEV_EXS_B64" "config/dev.exs"
        emit_ws_file_b64 "TEST_EXS_B64" "config/test.exs"
      fi
      if [ -d "$WORKSPACE_APP/lib" ] && [ ! -L "$WORKSPACE_APP/lib" ]; then
        _cnt_file="/tmp/phx_repo_scan_cnt.$$"
        trap 'rm -f -- "$_cnt_file"' EXIT
        : > "$_cnt_file"
        find -P lib \\( -name deps -o -name _build -o -name .git -o -name node_modules -o -name .elixir_ls -o -name .expert -o -name .opfs_deps -o -name .opfs_build \\) -prune -o -type f -name '*.ex' -exec sh -c '
          _ws="$1"; _real_ws="$2"; _cnt_file="$3"; _max_bytes="$4"; _max_repos="$5"; shift 5
          _nl="$(printf "\\nX")"; _nl="\${_nl%X}"
          _cr="$(printf "\\r")"
          for _raw in "$@"; do
            _n="$(wc -l < "$_cnt_file" 2>/dev/null | tr -d " \\t\\r\\n")"
            [ -n "$_n" ] || _n=0
            [ "$_n" -lt "$_max_repos" ] || exit 0
            _rf="\${_raw#./}"
            case "$_rf" in
              *"$_nl"*|*"$_cr"*|*"\\\\"*|""|"."|"/"*|*"/"|*"/.."|"../"*|*"/../"*|".."|*"/."|"./"*|*"/./"*|*"//"*) continue ;;
            esac
            case "$_rf" in
              lib/*.ex) ;;
              *) continue ;;
            esac
            _cur="$_ws"
            _rem="$_rf"
            _ok=1
            while [ -n "$_rem" ]; do
              case "$_rem" in
                */*) _seg="\${_rem%%/*}"; _rem="\${_rem#*/}" ;;
                *) _seg="$_rem"; _rem="" ;;
              esac
              [ -n "$_seg" ] && [ "$_seg" != "." ] && [ "$_seg" != ".." ] || { _ok=0; break; }
              _cur="$_cur/$_seg"
              if [ -L "$_cur" ]; then _ok=0; break; fi
            done
            [ "$_ok" = "1" ] || continue
            case "$_real_ws/$_rf" in
              "$_real_ws"/*) ;;
              *) continue ;;
            esac
            _abs="$_ws/$_rf"
            [ -f "$_abs" ] && [ ! -L "$_abs" ] || continue
            _sz="$(stat -c "%s" "$_abs" 2>/dev/null || stat -f "%z" "$_abs" 2>/dev/null || wc -c < "$_abs" 2>/dev/null | tr -d " \\t\\r\\n")"
            case "$_sz" in ""|*[!0-9]*) continue ;; esac
            [ "$_sz" -le "$_max_bytes" ] || continue
            grep -qE "(^|[^A-Za-z0-9_])use([[:space:]]*\\([[:space:]]*|[[:space:]]+)Ecto\\.Repo([^A-Za-z0-9_.]|$)" "$_abs" 2>/dev/null || continue
            printf "x\\n" >> "$_cnt_file"
            printf "REPO_FILE_B64="
            printf "%s" "$_rf" | base64 | tr -d "\\n\\r"
            printf "\\n"
            printf "REPO_CONTENT_B64="
            base64 < "$_abs" | tr -d "\\n\\r"
            printf "\\n"
          done
        ' _ "$WORKSPACE_APP" "$_SC_REAL_ROOT" "$_cnt_file" "$MAX_BYTES" "$MAX_REPOS" {} + 2>/dev/null || true
        rm -f -- "$_cnt_file"
        trap - EXIT
      fi
    `,
      "inspectProjectRepo"
    );

    const lines = String(res.stdout || "").split(/\r?\n/);
    const decoder = new TextDecoder("utf-8", { fatal: false });
    const decodeB64TextCapped = (b64, maxBytes = MAX_INSPECT_FILE_BYTES) => {
      try {
        const bytes = decodeBase64ToBytes(b64);
        if (bytes.byteLength > maxBytes) return null;
        return decoder.decode(bytes);
      } catch {
        return null;
      }
    };

    let mixExsContent = "";
    let devExsContent = "";
    let testExsContent = "";
    let hasMixExs = false;
    let hasDevExs = false;
    let hasTestExs = false;
    const rawRepoCandidates = [];
    let currentRepoPath = null;

    for (const line of lines) {
      if (line.startsWith("MIX_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("MIX_EXS_B64=".length));
        if (text !== null) {
          hasMixExs = true;
          mixExsContent = text;
        }
      } else if (line.startsWith("DEV_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("DEV_EXS_B64=".length));
        if (text !== null) {
          hasDevExs = true;
          devExsContent = text;
        }
      } else if (line.startsWith("TEST_EXS_B64=")) {
        const text = decodeB64TextCapped(line.slice("TEST_EXS_B64=".length));
        if (text !== null) {
          hasTestExs = true;
          testExsContent = text;
        }
      } else if (line.startsWith("REPO_FILE_B64=")) {
        currentRepoPath = null;
        if (rawRepoCandidates.length >= MAX_REPO_CANDIDATES) continue;
        const decodedPath = decodeB64TextCapped(line.slice("REPO_FILE_B64=".length), 1024);
        if (
          typeof decodedPath === "string" &&
          decodedPath.length > 0 &&
          !/^\s|\s$/.test(decodedPath) &&
          !/[\u0000-\u001f\u007f]/.test(decodedPath)
        ) {
          const checkPath = validateRelativeUploadPath(decodedPath);
          if (
            checkPath.ok &&
            checkPath.path === decodedPath &&
            checkPath.path.startsWith("lib/") &&
            checkPath.path.endsWith(".ex")
          ) {
            currentRepoPath = checkPath.path;
          }
        }
      } else if (line.startsWith("REPO_CONTENT_B64=") && currentRepoPath) {
        if (rawRepoCandidates.length < MAX_REPO_CANDIDATES) {
          const content = decodeB64TextCapped(line.slice("REPO_CONTENT_B64=".length));
          if (content !== null) {
            rawRepoCandidates.push({ relPath: currentRepoPath, content });
          }
        }
        currentRepoPath = null;
      }
    }

    return detectWorkspaceDbConfig({
      mixExsContent,
      hasMixExs,
      devExsContent,
      hasDevExs,
      testExsContent,
      hasTestExs,
      rawRepoCandidates,
    });
  }

  async function _getDatabaseConfigSnippetInternal(opts = {}) {
    ctx.assertNotDisposed("getDatabaseConfigSnippet");
    const targetEngine =
      typeof opts === "string"
        ? opts
        : opts?.targetEngine === "sqlite"
          ? "sqlite"
          : "postgres";
    const repoInfo = await _inspectProjectRepoInternal();
    const otpApp = repoInfo.otpApp || "demo";
    const repoModule = repoInfo.repoModule || "Demo.Repo";
    const activeProject = ctx.state.activeProject;
    let pgProjectForDb = activeProject;
    if (targetEngine === "postgres") {
      const candidateCustom =
        activeProject.dbEngine === "postgres" && isAllowedPostgresDbName(activeProject.customDbName)
          ? activeProject.customDbName
          : activeProject.dbEngine === "sqlite" && isAllowedPostgresDbName(activeProject.savedPgDbName)
            ? activeProject.savedPgDbName
            : null;
      let safeCandidateCustom = null;
      if (candidateCustom) {
        const otherClaimed = await getOtherProjectClaimedDbNames(activeProject.slug);
        if (ctx.isCustomPgDbNamePermitted(candidateCustom, otherClaimed)) {
          safeCandidateCustom = candidateCustom;
        }
      }
      pgProjectForDb = {
        ...activeProject,
        dbEngine: "postgres",
        customDbName: safeCandidateCustom,
      };
    }
    const dbName = ctx.getDbName(pgProjectForDb);
    const snippet =
      targetEngine === "sqlite"
        ? buildSqliteDevExsSnippet({
            otpApp,
            repoModule,
            defaultDbFile: `${otpApp}_dev.db`,
          })
        : buildPostgresDevExsSnippet({ otpApp, repoModule, dbName });

    return {
      snippet,
      otpApp,
      repoModule,
      dbName,
      adapter: repoInfo.adapter,
      canAutoSwitch: repoInfo.canAutoSwitch,
      reason: repoInfo.reason,
    };
  }

  async function readOptionalWorkspaceText(relPath) {
    const check = validateRelativeUploadPath(relPath);
    if (!check.ok) return null;
    const cleanRel = check.path;
    const absPath = `${WORKSPACE_APP_DIR}/${cleanRel}`;
    const res = await ctx.runExec(
      `
      MAX_BYTES=${MAX_INSPECT_FILE_BYTES}
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if is_safe_contained_path "$WORKSPACE_APP" ${shQuote(cleanRel)} && [ -f ${shQuote(absPath)} ] && [ ! -L ${shQuote(absPath)} ]; then
        _sz="$(stat -c '%s' ${shQuote(absPath)} 2>/dev/null || stat -f '%z' ${shQuote(absPath)} 2>/dev/null || wc -c < ${shQuote(absPath)} 2>/dev/null | tr -d '[:space:]')"
        case "$_sz" in
          ''|*[!0-9]*) exit 0 ;;
        esac
        if [ "$_sz" -le "$MAX_BYTES" ]; then
          printf 'FILE_B64='
          base64 < ${shQuote(absPath)} | tr -d '\\n\\r'
          printf '\\n'
        fi
      fi
    `,
      "readOptionalWorkspaceText"
    );
    const line = String(res.stdout || "")
      .split(/\r?\n/)
      .find((l) => l.startsWith("FILE_B64="));
    if (!line) return null;
    try {
      const bytes = decodeBase64ToBytes(line.slice("FILE_B64=".length));
      if (bytes.byteLength > MAX_INSPECT_FILE_BYTES) return null;
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } catch {
      return null;
    }
  }

  return {
    getOtherProjectClaimedDbNames,
    _inspectDatabaseInternal,
    _inspectProjectRepoInternal,
    _getDatabaseConfigSnippetInternal,
    readOptionalWorkspaceText,
  };
}
