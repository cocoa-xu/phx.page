// Workspace <-> OPFS incremental & full sync, debounced background sync with
// failed-sync requeue & exponential backoff, and rollback workspace restore.

import { WORKSPACE_SYNC_HELPERS_SH } from "./posix_sync_sh.js";
import {
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  isSyncExcludedRelPath,
  shQuote,
  validateRelativeUploadPath,
} from "./validators.js";

export function createOpfsSync(ctx) {
  let pendingSyncTimer = null;
  let pendingSyncPaths = new Set();
  let pendingFullSync = false;
  let inFlightSync = null;
  let syncRetryCount = 0;

  function trackInFlightSync(promise) {
    inFlightSync = promise;
    const clear = () => {
      if (inFlightSync === promise) {
        inFlightSync = null;
      }
    };
    promise.then(clear, clear);
    return promise;
  }

  function hasPendingSync() {
    return Boolean(
      pendingSyncTimer !== null ||
        pendingFullSync ||
        pendingSyncPaths.size > 0 ||
        inFlightSync !== null
    );
  }

  async function _syncWorkspaceToOpfsInternal(
    relPaths = null,
    { throwOnNotReady = false, forceFullSync = false } = {}
  ) {
    ctx.assertNotDisposed("syncWorkspaceToOpfs");
    if (!ctx.state.opfsMounted) {
      return { ok: true, skipped: "temporary", synced: 0 };
    }
    const isIncremental = Array.isArray(relPaths) && relPaths.length > 0;
    if (!ctx.state.workspaceInitOk && !(forceFullSync && !isIncremental)) {
      const reason = "Workspace OPFS init has not completed";
      if (throwOnNotReady) {
        throw new Error(reason);
      }
      ctx.log(`Skipping ${isIncremental ? "incremental" : "full"} OPFS sync (${reason})`);
      return { ok: false, skipped: true, synced: 0, reason };
    }

    const projDir = ctx.getProjectDir(ctx.state.activeProject);
    const ephemeralRemotePgPaths =
      ctx.state.remoteClusterPg &&
      Array.isArray(ctx.state.preRemotePgBackup?.files) &&
      ctx.state.preRemotePgBackup.files.length > 0
        ? new Set(
            ctx.state.preRemotePgBackup.files
              .map((f) => String(f?.relPath || "").replace(/^\/+/, ""))
              .filter(Boolean)
          )
        : null;

    if (isIncremental) {
      const validPaths = [];
      for (const raw of relPaths) {
        const clean = String(raw || "").replace(/^\/+/, "");
        const check = validateRelativeUploadPath(clean);
        if (!check.ok) continue;
        if (isSyncExcludedRelPath(check.path)) continue;
        if (ephemeralRemotePgPaths && ephemeralRemotePgPaths.has(check.path)) continue;
        validPaths.push(check.path);
      }
      if (validPaths.length === 0) return { synced: 0 };

      const cmds = [
        `set -e`,
        `WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}`,
        `PROJ_DIR=${shQuote(projDir)}`,
        `if [ ! -d "$PROJ_DIR" ]; then echo "Project OPFS directory missing ($PROJ_DIR)" >&2; exit 1; fi`,
        WORKSPACE_SYNC_HELPERS_SH,
        `resolve_root_realpath "$WORKSPACE_APP" || true`,
        `resolve_root_realpath "$PROJ_DIR"`,
      ];
      for (const rel of validPaths) {
        const qRel = shQuote(rel);
        cmds.push(`
          _rel=${qRel}
          if ! is_excluded_rel "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$PROJ_DIR" "$_rel"; then
            _src="$WORKSPACE_APP/$_rel"
            _dst="$PROJ_DIR/$_rel"
            if [ -L "$_src" ] || [ -L "$_dst" ]; then
              true
            elif [ -d "$_src" ]; then
              ensure_dir_replacing_files "$PROJ_DIR" "$_rel"
            elif [ -f "$_src" ]; then
              copy_file_atomic_safe "$WORKSPACE_APP" "$PROJ_DIR" "$_rel"
            elif [ ! -e "$_src" ]; then
              rm -rf -- "$_dst"
            fi
          fi
        `);
      }
      const res = await ctx.runExec(cmds.join("\n"), "syncWorkspaceToOpfs");
      if (res.code !== 0) {
        throw new Error(res.stderr || "Incremental OPFS sync failed");
      }
      return { synced: validPaths.length };
    }

    const ephemeralRemotePgGuardSh = ephemeralRemotePgPaths
      ? [
          `is_ephemeral_remote_pg_rel() {`,
          `  case "$1" in`,
          ...Array.from(ephemeralRemotePgPaths).map((p) => `    ${shQuote(p)}) return 0 ;;`),
          `    *) return 1 ;;`,
          `  esac`,
          `}`,
        ].join("\n")
      : `is_ephemeral_remote_pg_rel() { return 1; }`;

    const fullRes = await ctx.runExec(
      `
      set -e
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shQuote(projDir)}
      if [ -L "$PROJ_DIR" ]; then
        echo "Refusing symlinked project directory ($PROJ_DIR)" >&2
        exit 1
      fi
      mkdir -p "$PROJ_DIR"
      ${WORKSPACE_SYNC_HELPERS_SH}
      ${ephemeralRemotePgGuardSh}
      resolve_root_realpath "$WORKSPACE_APP" || true
      resolve_root_realpath "$PROJ_DIR"
      _list_file="$(umask 077 && mktemp /tmp/phx_fullsync_list.XXXXXX)"
      trap 'rm -f -- "$_list_file"' EXIT

      # 1. Ensure all non-excluded directories exist in OPFS (safe file-to-dir replacement)
      list_project_dirs "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_safe_contained_path "$WORKSPACE_APP" "$_rel" && is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          ensure_dir_replacing_files "$PROJ_DIR" "$_rel"
        fi
      done < "$_list_file"

      # 2. Copy added/modified regular files atomically
      list_project_files "$WORKSPACE_APP" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_ephemeral_remote_pg_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$WORKSPACE_APP" "$_rel" || ! is_safe_contained_path "$PROJ_DIR" "$_rel"; then
          continue
        fi
        if [ ! -f "$PROJ_DIR/$_rel" ] || [ -L "$PROJ_DIR/$_rel" ] || ! cmp -s "$WORKSPACE_APP/$_rel" "$PROJ_DIR/$_rel"; then
          copy_file_atomic_safe "$WORKSPACE_APP" "$PROJ_DIR" "$_rel"
        fi
      done < "$_list_file"

      # 3. Prune files removed from /workspace/app
      list_project_files "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_ephemeral_remote_pg_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        if [ ! -f "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ]; then
          rm -f -- "$PROJ_DIR/$_rel"
        fi
      done < "$_list_file"

      # 4. Prune removed empty directories (deepest first)
      list_project_dirs_depth "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        if [ ! -d "$WORKSPACE_APP/$_rel" ] || [ -L "$WORKSPACE_APP/$_rel" ]; then
          rmdir -- "$PROJ_DIR/$_rel" 2>/dev/null || true
        fi
      done < "$_list_file"

      if [ -L "$PROJ_DIR/.seed_complete" ]; then
        rm -f -- "$PROJ_DIR/.seed_complete"
      fi
      if [ ! -f "$PROJ_DIR/.seed_complete" ]; then
        (set -C; : > "$PROJ_DIR/.seed_complete")
      fi
      rm -f -- "$_list_file"
      trap - EXIT
    `,
      "syncWorkspaceToOpfs"
    );
    if (fullRes.code !== 0) {
      throw new Error(fullRes.stderr || "Full OPFS workspace sync failed");
    }
    return { synced: -1 };
  }

  function cancelPendingSync() {
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    pendingSyncPaths.clear();
    pendingFullSync = false;
    syncRetryCount = 0;
  }

  function armBackgroundSyncTimer(delayMs) {
    if (ctx.isControllerDisposed()) return;
    const rawDelay = typeof delayMs === "object" && delayMs !== null ? delayMs.delayMs : delayMs;
    const safeDelayMs = Number.isFinite(Number(rawDelay)) ? Math.max(0, Number(rawDelay)) : 800;
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    pendingSyncTimer = setTimeout(() => {
      pendingSyncTimer = null;
      if (ctx.isControllerDisposed()) return;
      ctx.flushSync().catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED" || ctx.isControllerDisposed()) return;
        ctx.log(`Background OPFS sync warning (${err.message})`);
        if (
          ctx.state.workspaceInitOk &&
          syncRetryCount < 4 &&
          (pendingFullSync || pendingSyncPaths.size > 0)
        ) {
          syncRetryCount += 1;
          const backoffMs = Math.min(15000, 1500 * 2 ** (syncRetryCount - 1));
          if (pendingSyncTimer === null) {
            armBackgroundSyncTimer(backoffMs);
          }
        }
      });
    }, safeDelayMs);
  }

  async function _flushSyncInternal() {
    ctx.assertNotDisposed("flushSync");
    if (pendingSyncTimer !== null) {
      clearTimeout(pendingSyncTimer);
      pendingSyncTimer = null;
    }
    if (!ctx.state.opfsMounted) {
      pendingFullSync = false;
      pendingSyncPaths.clear();
      return { ok: true, skipped: "temporary", synced: 0, flushed: false };
    }
    const doFull = pendingFullSync;
    const paths = Array.from(pendingSyncPaths);
    pendingFullSync = false;
    pendingSyncPaths.clear();

    if (!doFull && paths.length === 0) {
      return { synced: 0, flushed: false };
    }

    try {
      const res = await _syncWorkspaceToOpfsInternal(doFull ? null : paths);
      if (res?.skipped) {
        if (!ctx.isControllerDisposed()) {
          if (doFull) pendingFullSync = true;
          for (const p of paths) pendingSyncPaths.add(p);
        }
        return { ...res, flushed: false };
      }
      syncRetryCount = 0;
      return { ...res, flushed: true };
    } catch (err) {
      if (!ctx.isControllerDisposed()) {
        if (doFull) pendingFullSync = true;
        for (const p of paths) pendingSyncPaths.add(p);
      }
      throw err;
    }
  }

  function scheduleSyncToOpfs(relPaths = null, delayMs = 800) {
    if (ctx.isControllerDisposed() || !ctx.state.opfsMounted) return;
    const isIncremental = Array.isArray(relPaths) && relPaths.length > 0;
    if (!isIncremental && !ctx.state.workspaceInitOk) {
      ctx.log("Skipping scheduled full OPFS sync because workspace init has not completed");
      return;
    }
    if (isIncremental) {
      for (const p of relPaths) pendingSyncPaths.add(p);
    } else {
      pendingFullSync = true;
    }
    syncRetryCount = 0;
    armBackgroundSyncTimer(delayMs);
  }

  async function restoreWorkspaceFromProjectOpfs(project, prevDbBackupPath = null) {
    ctx.assertNotDisposed("restoreWorkspaceFromProjectOpfs");
    if (!ctx.state.opfsMounted) {
      if (prevDbBackupPath && project?.dbEngine === "sqlite" && !project?.dbDeleted) {
        const sqlitePath = ctx.getSqlitePath(project);
        await ctx
          .runExec(
            `
          set -e
          SQLITE_DB=${shQuote(sqlitePath)}
          DB_BACKUP=${shQuote(prevDbBackupPath)}
          if [ -f "$DB_BACKUP" ]; then
            mkdir -p ${shQuote(SQLITE_DIR)}
            rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
            cp -a "$DB_BACKUP" "$SQLITE_DB"
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn "$SQLITE_DB" ${WORKSPACE_APP_DIR}/demo_dev.db
          fi
        `,
            "restoreTemporarySqliteBackup"
          )
          .catch(() => {});
      }
      return;
    }
    const projDir = ctx.getProjectDir(project);
    const sqlitePath = ctx.getSqlitePath(project);
    const engine = project.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbDeletedFlag = project.dbDeleted ? "1" : "0";
    const backupPathArg = prevDbBackupPath || "";

    const res = await ctx.runExec(
      `
      set -e
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shQuote(projDir)}
      SQLITE_DB=${shQuote(sqlitePath)}
      ENGINE=${shQuote(engine)}
      DB_DELETED=${dbDeletedFlag}
      DB_BACKUP=${shQuote(backupPathArg)}
      ${WORKSPACE_SYNC_HELPERS_SH}

      if [ ! -d "$PROJ_DIR" ] || [ -L "$PROJ_DIR" ]; then
        echo "OPFS backup directory missing or symlinked" >&2
        exit 1
      fi

      resolve_root_realpath "$WORKSPACE_APP" || true
      resolve_root_realpath "$PROJ_DIR"

      _list_file="$(umask 077 && mktemp /tmp/phx_rollback_list.XXXXXX)"
      trap 'rm -f -- "$_list_file"' EXIT

      list_project_dirs "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_safe_contained_path "$PROJ_DIR" "$_rel" && is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"
        fi
      done < "$_list_file"

      list_project_files "$PROJ_DIR" > "$_list_file"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$PROJ_DIR" "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          continue
        fi
        copy_file_atomic_safe "$PROJ_DIR" "$WORKSPACE_APP" "$_rel"
      done < "$_list_file"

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
        fi
      done < "$_list_file"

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

      rm -f "$_list_file"
      trap - EXIT

      if [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$WORKSPACE_APP/deps" ]; then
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
      if [ -d "$PROJ_DIR/.opfs_build" ] && [ ! -L "$PROJ_DIR/.opfs_build" ] \
        && [ -d "$PROJ_DIR/.opfs_deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ] \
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
            if [ "$_bld_name" = "demo" ]; then continue; fi
            if [ ! -d "$PROJ_DIR/.opfs_deps/$_bld_name" ] || [ -L "$PROJ_DIR/.opfs_deps/$_bld_name" ]; then continue; fi
            if [ -n "$(find -P "$PROJ_DIR/.opfs_deps/$_bld_name" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            if [ -L "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then continue; fi
            if [ -e "$WORKSPACE_APP/_build/dev/lib/$_bld_name" ]; then
              rm -rf -- "$WORKSPACE_APP/_build/dev/lib/$_bld_name" || continue
            fi
            cp -a -- "$_bld_entry" "$WORKSPACE_APP/_build/dev/lib/$_bld_name" 2>/dev/null || true
          done
        fi
      fi

      if is_safe_contained_path "$WORKSPACE_APP" "_build/dev/lib/demo" && [ ! -L "$WORKSPACE_APP/_build/dev/lib/demo" ]; then
        rm -rf "$WORKSPACE_APP/_build/dev/lib/demo"
      fi
      find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" -type f \\( -name "*.ex" -o -name "*.exs" -o -name "*.heex" \\) -exec touch {} + 2>/dev/null || true

      if [ "$ENGINE" = "sqlite" ]; then
        if [ "$DB_DELETED" = "1" ]; then
          rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
          rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
        else
          mkdir -p ${shQuote(SQLITE_DIR)}
          if [ -n "$DB_BACKUP" ] && [ -f "$DB_BACKUP" ]; then
            rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
            cp -a "$DB_BACKUP" "$SQLITE_DB"
          fi
          rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
          ln -sfn "$SQLITE_DB" "$WORKSPACE_APP/demo_dev.db"
        fi
      else
        rm -f "$WORKSPACE_APP/demo_dev.db" "$WORKSPACE_APP/demo_dev.db-wal" "$WORKSPACE_APP/demo_dev.db-shm" "$WORKSPACE_APP/demo_dev.db-journal"
      fi
    `,
      "restoreWorkspaceFromProjectOpfs"
    );
    if (res.code !== 0) {
      throw new Error(
        res.stderr?.trim() || res.stdout?.trim() || "Failed to restore workspace from OPFS"
      );
    }
  }

  return {
    trackInFlightSync,
    hasPendingSync,
    _syncWorkspaceToOpfsInternal,
    cancelPendingSync,
    armBackgroundSyncTimer,
    _flushSyncInternal,
    scheduleSyncToOpfs,
    restoreWorkspaceFromProjectOpfs,
  };
}
