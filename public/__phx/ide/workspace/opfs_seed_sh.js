// Pure POSIX sh script builders for OPFS bootstrap, atomic first-visit
// .seed.$$ + .seed_complete seeding, empty-OPFS PG self-heal, and return-visit
// workspace restore with SHA-256 verified .opfs_build restoration.

import { WORKSPACE_SYNC_HELPERS_SH } from "./posix_sync_sh.js";
import {
  ACTIVE_PROJECT_JSON,
  OPFS_DATA_DIR,
  PROJECTS_ROOT,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  shQuote,
} from "./validators.js";

export function buildOpfsPrepSh() {
  return `
      set -e
      if [ -L ${OPFS_DATA_DIR} ] || [ -L ${PROJECTS_ROOT} ] || [ -L /data/databases ] || [ -L ${SQLITE_DIR} ]; then
        echo "Refusing symlinked OPFS data directory" >&2
        exit 1
      fi
      mkdir -p /mnt/local ${OPFS_DATA_DIR} ${PROJECTS_ROOT} ${SQLITE_DIR} /data/databases/postgres /data/hex /data/mix /data/apt/archives
      if [ -b /dev/wdd ] && ! mountpoint -q ${OPFS_DATA_DIR}; then
        mount -t ext4 -o noatime,nodelalloc,commit=1 /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || mount -t ext4 -o noatime,commit=1 /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || mount /dev/wdd ${OPFS_DATA_DIR} 2>/dev/null || true
        if [ -L ${PROJECTS_ROOT} ] || [ -L /data/databases ] || [ -L ${SQLITE_DIR} ]; then
          echo "Refusing symlinked OPFS project or database directory" >&2
          exit 1
        fi
        mkdir -p ${PROJECTS_ROOT} ${SQLITE_DIR} /data/databases/postgres /data/hex /data/mix /data/apt/archives
      fi
      OPFS_MOUNTED=0
      if mountpoint -q ${OPFS_DATA_DIR} 2>/dev/null; then
        OPFS_MOUNTED=1
      fi
      if [ "$OPFS_MOUNTED" = "1" ]; then
        if [ -d /opt/phx/hex_home ] && [ ! -f /data/hex/.phx_seed_ok ]; then
          if cp -a /opt/phx/hex_home/. /data/hex/ 2>/dev/null; then
            sync 2>/dev/null || true
            touch /data/hex/.phx_seed_ok 2>/dev/null || true
          fi
        fi
        _NEED_MIX_SEED=0
        if [ -d /opt/phx/mix_home ]; then
          if [ ! -f /data/mix/.phx_seed_ok ]; then
            _NEED_MIX_SEED=1
          elif [ -d /opt/phx/mix_home/archives ] && ! find /data/mix/archives -name 'Elixir.Hex.beam' 2>/dev/null | grep -q .; then
            _NEED_MIX_SEED=1
          fi
        fi
        if [ "$_NEED_MIX_SEED" = "1" ]; then
          if cp -a /opt/phx/mix_home/. /data/mix/ 2>/dev/null; then
            sync 2>/dev/null || true
            touch /data/mix/.phx_seed_ok 2>/dev/null || true
          fi
        fi
        if [ -f /data/hex/.phx_seed_ok ]; then
          rm -rf /root/.hex 2>/dev/null || true
          ln -sfn /data/hex /root/.hex
        fi
        if [ -f /data/mix/.phx_seed_ok ]; then
          rm -rf /root/.mix 2>/dev/null || true
          ln -sfn /data/mix /root/.mix
        fi
      fi
      echo "OPFS_MOUNTED=$OPFS_MOUNTED"
      if [ "$OPFS_MOUNTED" = "1" ] && [ -f ${shQuote(ACTIVE_PROJECT_JSON)} ]; then
        cat ${shQuote(ACTIVE_PROJECT_JSON)}
      fi
    `;
}

export function buildTempSqliteInitSh({ sqlitePath, bootedEngine, dbDeletedFlag }) {
  return `
            set -e
            WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
            SQLITE_DB=${shQuote(sqlitePath)}
            BOOTED_ENGINE=${shQuote(bootedEngine)}
            DB_DELETED=${dbDeletedFlag}
            if [ "$BOOTED_ENGINE" = "postgres" ] && [ -d /opt/phx/app ]; then
              for _base_rel in mix.exs lib/demo/repo.ex config/dev.exs config/test.exs; do
                if [ -f "/opt/phx/app/$_base_rel" ]; then
                  _dst_dir="$(dirname "$WORKSPACE_APP/$_base_rel")"
                  if [ ! -L "$_dst_dir" ]; then
                    mkdir -p -- "$_dst_dir"
                    rm -f -- "$WORKSPACE_APP/$_base_rel"
                    cp -a -- "/opt/phx/app/$_base_rel" "$WORKSPACE_APP/$_base_rel"
                  fi
                fi
              done
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/demo"
              if [ "$DB_DELETED" != "1" ] && [ -f /opt/phx/app/demo_dev.db ] && [ ! -d "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f -- "$WORKSPACE_APP/demo_dev.db"
                cp -a -- /opt/phx/app/demo_dev.db "$WORKSPACE_APP/demo_dev.db"
              fi
            fi
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f "$WORKSPACE_APP/demo_dev.db"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shQuote(SQLITE_DIR)}
              if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                echo "Refusing directory at demo_dev.db" >&2
                exit 1
              fi
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          `;
}

export function buildOpfsSeedOrRestoreSh({
  projDir,
  sqlitePath,
  engine,
  bootedEngine,
  stoppedPhoenixBeforeRestore,
  dbDeletedFlag,
  isNonDefaultTemplate,
  isNonPhoenixRepo,
}) {
  return `
        set -e
        WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
        PROJ_DIR=${shQuote(projDir)}
        SQLITE_DB=${shQuote(sqlitePath)}
        ENGINE=${shQuote(engine)}
        BOOTED_ENGINE=${shQuote(bootedEngine)}
        STOPPED_BEFORE=${stoppedPhoenixBeforeRestore ? "1" : "0"}
        DB_DELETED=${dbDeletedFlag}
        NON_DEFAULT_TPL=${isNonDefaultTemplate ? "1" : "0"}
        IS_NON_PHOENIX_REPO=${isNonPhoenixRepo ? "1" : "0"}
        ${WORKSPACE_SYNC_HELPERS_SH}

        resolve_root_realpath "$WORKSPACE_APP" || true
        rm -rf -- "\${PROJ_DIR}.seed."* 2>/dev/null || true

        # Recover cleanly if a broken partial directory exists without .seed_complete or mix.exs
        if [ -L "$PROJ_DIR" ]; then
          echo "Refusing symlinked project directory ($PROJ_DIR)" >&2
          exit 1
        fi
        if [ -d "$PROJ_DIR" ] && [ ! -f "$PROJ_DIR/.seed_complete" ] && [ ! -f "$PROJ_DIR/mix.exs" ]; then
          rm -rf -- "$PROJ_DIR"
        fi

        if [ ! -d "$PROJ_DIR" ]; then
          # Self-heal stale localStorage "postgres" hint on empty OPFS: restore clean SQLite files from /opt/phx/app
          if [ "$BOOTED_ENGINE" = "postgres" ] && [ "$ENGINE" = "sqlite" ] && [ -d /opt/phx/app ]; then
            for _base_rel in mix.exs lib/demo/repo.ex config/dev.exs config/test.exs; do
              if [ -f "/opt/phx/app/$_base_rel" ]; then
                _dst_dir="$(dirname "$WORKSPACE_APP/$_base_rel")"
                if [ ! -L "$_dst_dir" ]; then
                  mkdir -p -- "$_dst_dir"
                  rm -f -- "$WORKSPACE_APP/$_base_rel"
                  cp -a -- "/opt/phx/app/$_base_rel" "$WORKSPACE_APP/$_base_rel"
                fi
              fi
            done
            rm -rf -- "$WORKSPACE_APP/_build/dev/lib/demo"
            if [ "$DB_DELETED" != "1" ] && [ -f /opt/phx/app/demo_dev.db ] && [ ! -d "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f -- "$WORKSPACE_APP/demo_dev.db"
              cp -a -- /opt/phx/app/demo_dev.db "$WORKSPACE_APP/demo_dev.db"
            fi
          fi
          # First visit: atomically seed OPFS project into temp dir so partial seeds never persist
          _SEED_TMP="\${PROJ_DIR}.seed.$$"
          _list_file="$(umask 077 && mktemp /tmp/phx_seed_list.XXXXXX)"
          trap 'rm -rf -- "$_SEED_TMP" "$_list_file"' EXIT
          rm -rf -- "$_SEED_TMP" && mkdir -p -- "$_SEED_TMP"
          resolve_root_realpath "$_SEED_TMP"
          list_project_dirs "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$_SEED_TMP" "$_rel"; then
              ensure_dir_replacing_files "$_SEED_TMP" "$_rel"
            fi
          done < "$_list_file"

          list_project_files "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$_SEED_TMP" "$_rel"; then
              continue
            fi
            copy_file_atomic_safe "$WORKSPACE_APP" "$_SEED_TMP" "$_rel"
          done < "$_list_file"

          sync 2>/dev/null || true
          : > "$_SEED_TMP/.seed_complete"
          mv -- "$_SEED_TMP" "$PROJ_DIR"
          sync 2>/dev/null || true
          rm -f -- "$_list_file"
          trap - EXIT

          if [ "$IS_NON_PHOENIX_REPO" = "1" ]; then
            if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f "$WORKSPACE_APP/demo_dev.db"
            fi
            rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
          elif [ "$ENGINE" = "sqlite" ]; then
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shQuote(SQLITE_DIR)}
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          fi
          echo "MODE=SEEDED"
          echo "MIX_CHANGED=0"
          echo "MIX_FILES_CHANGED=0"
          echo "CONFIG_CHANGED=0"
          echo "CODE_CHANGED=0"
          echo "SUPERVISION_CHANGED=$NON_DEFAULT_TPL"
        else
          # Return visit: non-destructively restore persisted user files
          resolve_root_realpath "$PROJ_DIR"
          _list_file="$(umask 077 && mktemp /tmp/phx_restore_list.XXXXXX)"
          _SNAP_MIX_TMP=""
          trap 'rm -f -- "$_list_file"; if [ -n "$_SNAP_MIX_TMP" ]; then rm -f -- "$_SNAP_MIX_TMP"; fi' EXIT
          if [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ]; then
            _SNAP_MIX_TMP="$(umask 077 && mktemp /tmp/phx_snap_mix.XXXXXX)"
            cp -- "$WORKSPACE_APP/mix.exs" "$_SNAP_MIX_TMP"
          fi
          _PRE_RESTORE_MIX_DIFF=0
          MIX_FILES_CHANGED=0
          if [ -f "$PROJ_DIR/mix.exs" ] && [ ! -L "$PROJ_DIR/mix.exs" ] && [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ]; then
            if ! mix_exs_hot_equiv "$PROJ_DIR/mix.exs" "$WORKSPACE_APP/mix.exs"; then
              _PRE_RESTORE_MIX_DIFF=1
              MIX_FILES_CHANGED=1
            fi
          elif [ -f "$PROJ_DIR/mix.exs" ] || [ -f "$WORKSPACE_APP/mix.exs" ]; then
            MIX_FILES_CHANGED=1
          fi
          if [ -f "$PROJ_DIR/mix.lock" ] && [ ! -L "$PROJ_DIR/mix.lock" ] && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
            if ! cmp -s "$PROJ_DIR/mix.lock" "$WORKSPACE_APP/mix.lock"; then
              MIX_FILES_CHANGED=1
            fi
          elif [ -f "$PROJ_DIR/mix.lock" ] || [ -f "$WORKSPACE_APP/mix.lock" ]; then
            MIX_FILES_CHANGED=1
          fi

          CODE_CHANGED=0
          CONFIG_CHANGED=0
          SUPERVISION_CHANGED="$NON_DEFAULT_TPL"

          # 1. Ensure persisted directories exist (safe file-to-dir replacement, symlink-safe)
          list_project_dirs "$PROJ_DIR" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if is_safe_contained_path "$PROJ_DIR" "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
              if [ -e "$WORKSPACE_APP/$_rel" ] && [ ! -d "$WORKSPACE_APP/$_rel" ]; then
                CODE_CHANGED=1
                case "$_rel" in
                  config/*) CONFIG_CHANGED=1 ;;
                  lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                esac
              fi
              ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"
            fi
          done < "$_list_file"

          # 2. Atomically copy only added or modified files into place (preserves live serving)
          list_project_files "$PROJ_DIR" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
              continue
            fi
            if [ ! -f "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ] || ! cmp -s "$PROJ_DIR/$_rel" "$WORKSPACE_APP/$_rel"; then
              if copy_file_atomic_safe "$PROJ_DIR" "$WORKSPACE_APP" "$_rel"; then
                CODE_CHANGED=1
                case "$_rel" in
                  mix.exs)
                    if [ -z "$_SNAP_MIX_TMP" ] || ! mix_exs_hot_equiv "$_SNAP_MIX_TMP" "$WORKSPACE_APP/mix.exs"; then
                      MIX_FILES_CHANGED=1
                    fi
                    ;;
                  mix.lock) MIX_FILES_CHANGED=1 ;;
                  config/*) CONFIG_CHANGED=1 ;;
                  lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                esac
              fi
            fi
          done < "$_list_file"

          # 3. Prune files present in /workspace/app that were removed from OPFS project
          list_project_files "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
              continue
            fi
            if [ ! -f "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
              rm -f -- "$WORKSPACE_APP/$_rel"
              CODE_CHANGED=1
              case "$_rel" in
                mix.exs|mix.lock) MIX_FILES_CHANGED=1 ;;
                config/*) CONFIG_CHANGED=1 ;;
                lib/demo/application.ex) SUPERVISION_CHANGED=1 ;;
                lib/demo_web/fast_dev_checks.ex) ;;
                lib/*.ex) SUPERVISION_CHANGED=1 ;;
              esac
            fi
          done < "$_list_file"

          # 4. Prune empty directories removed from OPFS project (deepest first)
          list_project_dirs_depth "$WORKSPACE_APP" > "$_list_file"
          while IFS= read -r _entry; do
            _rel="\${_entry#./}"
            [ -n "$_rel" ] || continue
            if is_excluded_rel "$_rel"; then continue; fi
            if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
              continue
            fi
            if [ ! -d "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ]; then
              rmdir -- "$WORKSPACE_APP/$_rel" 2>/dev/null || true
            fi
          done < "$_list_file"

          if [ -L "$PROJ_DIR/.seed_complete" ]; then
            rm -f -- "$PROJ_DIR/.seed_complete"
          fi
          if [ ! -f "$PROJ_DIR/.seed_complete" ]; then
            (set -C; : > "$PROJ_DIR/.seed_complete")
          fi
          rm -f -- "$_list_file"

          # Snapshot-matched mix.exs and mix.lock always win over stale .opfs_deps/.mix_sha
          MIX_CHANGED=0
          _MIX_SHA_FILE="$PROJ_DIR/.opfs_deps/.mix_sha"
          if [ "$ENGINE" = "$BOOTED_ENGINE" ] && [ "$_PRE_RESTORE_MIX_DIFF" = "0" ] && [ "$MIX_FILES_CHANGED" = "0" ]; then
            MIX_CHANGED=0
            if [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ -f "$_MIX_SHA_FILE" ] && [ ! -L "$_MIX_SHA_FILE" ]; then
              if _cur_mix_sha="$(compute_mix_sha "$WORKSPACE_APP" 2>/dev/null)" && [ -n "$_cur_mix_sha" ]; then
                printf '%s\\n' "$_cur_mix_sha" > "$_MIX_SHA_FILE.tmp.$$" && mv -f -- "$_MIX_SHA_FILE.tmp.$$" "$_MIX_SHA_FILE" 2>/dev/null || true
              fi
            fi
          elif [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ -f "$_MIX_SHA_FILE" ] && [ ! -L "$_MIX_SHA_FILE" ] && [ -f "$WORKSPACE_APP/mix.exs" ]; then
            _cur_mix_sha="$(compute_mix_sha "$WORKSPACE_APP" 2>/dev/null || true)"
            _saved_mix_sha="$(tr -d '[:space:]' < "$_MIX_SHA_FILE" 2>/dev/null || true)"
            if [ -n "$_cur_mix_sha" ] && [ "$_cur_mix_sha" = "$_saved_mix_sha" ]; then
              MIX_CHANGED=0
            else
              MIX_CHANGED=1
            fi
          elif [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ] && [ "$ENGINE" = "$BOOTED_ENGINE" ] && [ -n "$_SNAP_MIX_TMP" ] && [ -f "$_SNAP_MIX_TMP" ]; then
            if ! mix_exs_hot_equiv "$WORKSPACE_APP/mix.exs" "$_SNAP_MIX_TMP"; then
              MIX_CHANGED=1
            fi
          elif [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ] && [ -f /opt/phx/app/mix.exs ]; then
            if ! mix_exs_hot_equiv "$WORKSPACE_APP/mix.exs" /opt/phx/app/mix.exs; then
              MIX_CHANGED=1
            fi
          elif [ "$_PRE_RESTORE_MIX_DIFF" = "1" ]; then
            MIX_CHANGED=1
          fi
          if [ -n "$_SNAP_MIX_TMP" ]; then
            rm -f -- "$_SNAP_MIX_TMP"
          fi
          trap - EXIT

          # Keep prebooted BEAM alive with zero restart when snapshot engine/mix/config/supervision match.
          KEEP_LIVE_BEAM=0
          if [ "$STOPPED_BEFORE" = "0" ] && [ "$ENGINE" = "$BOOTED_ENGINE" ] && [ "$MIX_CHANGED" = "0" ] && [ "$MIX_FILES_CHANGED" = "0" ] && [ "$CONFIG_CHANGED" = "0" ] && [ "$SUPERVISION_CHANGED" = "0" ]; then
            KEEP_LIVE_BEAM=1
          fi

          # Verify OPFS-cached compiled app BEAMs BEFORE restoring .opfs_build/<app> (only when restarting BEAM)
          APP_BUILD_HIT=0
          _CACHED_APP_NAME=""
          _APP_SHA_FILE="$PROJ_DIR/.opfs_build/.app_src_sha"
          _APP_NAME_FILE="$PROJ_DIR/.opfs_build/.app_name"
          if [ "$KEEP_LIVE_BEAM" = "0" ] \
            && [ "$MIX_CHANGED" = "0" ] \
            && [ ! -L "$PROJ_DIR/.opfs_build" ] \
            && [ -f "$_APP_SHA_FILE" ] && [ ! -L "$_APP_SHA_FILE" ] \
            && [ -f "$_APP_NAME_FILE" ] && [ ! -L "$_APP_NAME_FILE" ]; then
            _saved_app_name="$(tr -d '[:space:]' < "$_APP_NAME_FILE" 2>/dev/null || true)"
            _saved_app_sha="$(tr -d '[:space:]' < "$_APP_SHA_FILE" 2>/dev/null || true)"
            case "$_saved_app_name" in
              ""|*[!a-z0-9_]*|[0-9_]*) _saved_app_name="" ;;
            esac
            _CACHED_APP_NAME="$_saved_app_name"
            if [ -n "$_saved_app_name" ] && [ -n "$_saved_app_sha" ] \
              && [ -d "$PROJ_DIR/.opfs_build/$_saved_app_name/ebin" ] \
              && [ ! -L "$PROJ_DIR/.opfs_build/$_saved_app_name" ] \
              && [ -z "$(find -P "$PROJ_DIR/.opfs_build/$_saved_app_name" -type l 2>/dev/null | head -n 1)" ]; then
              _cur_app_sha="$(compute_app_src_sha "$WORKSPACE_APP" "$ENGINE" 2>/dev/null || true)"
              if [ -n "$_cur_app_sha" ] && [ "$_cur_app_sha" = "$_saved_app_sha" ]; then
                APP_BUILD_HIT=1
              fi
            fi
          fi

          # Restore any OPFS-persisted extra deps & compiled _build libs (symlink-contained, only when BEAM restarts)
          if [ "$KEEP_LIVE_BEAM" = "0" ] && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
            mkdir -p "$WORKSPACE_APP/deps"
            if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
              for _dep_entry in "$PROJ_DIR/.opfs_deps"/*; do
                if [ ! -e "$_dep_entry" ] && [ ! -L "$_dep_entry" ]; then continue; fi
                if [ -L "$_dep_entry" ]; then continue; fi
                if [ -n "$(find -P "$_dep_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
                _dep_name="$(basename -- "$_dep_entry")"
                if [ "$_dep_name" = ".mix_sha" ]; then continue; fi
                if [ -L "$WORKSPACE_APP/deps/$_dep_name" ]; then continue; fi
                if [ -e "$WORKSPACE_APP/deps/$_dep_name" ]; then
                  rm -rf -- "$WORKSPACE_APP/deps/$_dep_name" || continue
                fi
                cp -a -- "$_dep_entry" "$WORKSPACE_APP/deps/$_dep_name" 2>/dev/null || true
              done
              rm -f "$WORKSPACE_APP/deps/.mix_sha"
            fi
          fi
          APP_BUILD_RESTORED=0
          if [ "$KEEP_LIVE_BEAM" = "0" ] && [ "$MIX_CHANGED" = "0" ] && [ -d "$PROJ_DIR/.opfs_build" ] && [ ! -L "$PROJ_DIR/.opfs_build" ] \
            && [ ! -L "$WORKSPACE_APP/_build" ] \
            && [ ! -L "$WORKSPACE_APP/_build/dev" ] \
            && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
            mkdir -p "$WORKSPACE_APP/_build/dev/lib"
            if [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ]; then
              for _bld_entry in "$PROJ_DIR/.opfs_build"/*; do
                if [ ! -e "$_bld_entry" ] && [ ! -L "$_bld_entry" ]; then continue; fi
                if [ -L "$_bld_entry" ]; then continue; fi
                if [ ! -d "$_bld_entry" ]; then continue; fi
                if [ -n "$(find -P "$_bld_entry" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
                _bld_name="$(basename -- "$_bld_entry")"
                _is_verified_app=0
                if [ "$APP_BUILD_HIT" = "1" ] && [ -n "$_CACHED_APP_NAME" ] && [ "$_bld_name" = "$_CACHED_APP_NAME" ]; then
                  _is_verified_app=1
                elif [ "$_bld_name" != "demo" ] \
                  && [ "$_bld_name" != "$_CACHED_APP_NAME" ] \
                  && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] \
                  && [ -d "$PROJ_DIR/.opfs_deps/$_bld_name" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$_bld_name" ] \
                  && [ -z "$(find -P "$PROJ_DIR/.opfs_deps/$_bld_name" -type l 2>/dev/null | head -n 1)" ]; then
                  :
                else
                  continue
                fi
                if [ -L "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then continue; fi
                if [ -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then
                  rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_bld_name" || continue
                fi
                if cp -a -- "$_bld_entry" "$WORKSPACE_APP/_build/dev/lib/$_bld_name" 2>/dev/null; then
                  if [ "$_is_verified_app" = "1" ]; then
                    if [ -d "$WORKSPACE_APP/priv" ] && [ ! -L "$WORKSPACE_APP/priv" ] && [ ! -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv" ]; then
                      ln -sfn ../../../../priv "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv"
                    fi
                    APP_BUILD_RESTORED=1
                  elif [ -d "$WORKSPACE_APP/deps/$_bld_name/priv" ] && [ ! -L "$WORKSPACE_APP/deps/$_bld_name/priv" ] && [ ! -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv" ]; then
                    ln -sfn "../../../../deps/$_bld_name/priv" "$WORKSPACE_APP/_build/dev/lib/$_bld_name/priv"
                  fi
                fi
              done
            fi
          fi
          if [ "$APP_BUILD_RESTORED" != "1" ]; then
            APP_BUILD_HIT=0
          fi

          # Touch restored Elixir source files so Phoenix CodeReloader detects edits when build cache was not applied
          if [ "$CODE_CHANGED" = "1" ] && [ "$APP_BUILD_HIT" = "0" ]; then
            find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" \\) -exec touch {} + 2>/dev/null || true
          fi

          if [ "$IS_NON_PHOENIX_REPO" = "1" ]; then
            if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
              rm -f "$WORKSPACE_APP/demo_dev.db"
            fi
            rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
          elif [ "$ENGINE" = "sqlite" ]; then
            if [ "$DB_DELETED" = "1" ]; then
              rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
              if [ ! -d "$WORKSPACE_APP/demo_dev.db" ] || [ -L "$WORKSPACE_APP/demo_dev.db" ]; then
                rm -f "$WORKSPACE_APP/demo_dev.db"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
            else
              mkdir -p ${shQuote(SQLITE_DIR)}
              if [ -d "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                echo "Refusing directory at demo_dev.db" >&2
                exit 1
              fi
              if [ ! -f "$SQLITE_DB" ] && [ -f "$WORKSPACE_APP/demo_dev.db" ] && [ ! -L "$WORKSPACE_APP/demo_dev.db" ]; then
                if command -v sqlite3 >/dev/null 2>&1; then
                  sqlite3 "$WORKSPACE_APP/demo_dev.db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                fi
                cp -a "$WORKSPACE_APP/demo_dev.db" "$SQLITE_DB"
              fi
              rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
              ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
            fi
          fi

          echo "MODE=RESTORED"
          echo "MIX_CHANGED=$MIX_CHANGED"
          echo "MIX_FILES_CHANGED=$MIX_FILES_CHANGED"
          echo "CONFIG_CHANGED=$CONFIG_CHANGED"
          echo "CODE_CHANGED=$CODE_CHANGED"
          echo "SUPERVISION_CHANGED=$SUPERVISION_CHANGED"
          echo "APP_BUILD_HIT=$APP_BUILD_HIT"
        fi
      `;
}
