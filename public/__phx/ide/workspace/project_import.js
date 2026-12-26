// External repository / archive project import with upfront path validation,
// batched + streaming symlink-safe file writes, and full OPFS/temp rollback.

import { parseMixAppName } from "../elixir/mix_exs_parser.js";
import {
  WORKSPACE_SYNC_HELPERS_SH,
  buildSafeClearAppBuildSh,
  buildSafeClearConsolidatedSh,
} from "./posix_sync_sh.js";
import {
  DEFAULT_PG_MAJOR,
  MAX_INSPECT_FILE_BYTES,
  OTP_APP_RE,
  PHX_RESTART_FLAG,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  drainReadableText,
  encodeBytesBase64,
  isAllowedPostgresDbName,
  isSyncExcludedRelPath,
  normalizePgMajor,
  sanitizeSlug,
  shQuote,
  validateRelativeUploadPath,
} from "./validators.js";

export function createProjectImporter(ctx) {
  async function writeImportedFileBytes(relPath, bytes) {
    const absPath = `${WORKSPACE_APP_DIR}/${relPath}`;
    if (typeof ctx.spawnInVm === "function") {
      const sh = `
        set -e
        WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
        REL=${shQuote(relPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        resolve_root_realpath "$WORKSPACE_APP"
        if is_excluded_rel "$REL" || ! is_safe_contained_path "$WORKSPACE_APP" "$REL"; then
          echo "Unsafe workspace target path ($REL)" >&2
          exit 1
        fi
        case "$REL" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${REL%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$REL"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        cat > "$_tmp" && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `;
      const proc = await ctx.spawnInVm("sh", ["-c", sh], { pty: false, user: "root" });
      ctx.assertNotDisposed("importExternalProject");
      const feedStdin = async () => {
        if (!proc.stdin || typeof proc.stdin.getWriter !== "function") return;
        const writer = proc.stdin.getWriter();
        try {
          if (bytes.byteLength > 0) {
            await writer.write(bytes);
          }
          await writer.close();
        } finally {
          try {
            writer.releaseLock();
          } catch {}
        }
      };
      const [, errText] = await Promise.all([
        drainReadableText(proc.stdout),
        drainReadableText(proc.stderr),
        feedStdin(),
      ]);
      const end = await proc.ended;
      const code = end?.type === "exit" ? end.code : proc.exitCode ?? 1;
      if (code !== 0) {
        throw new Error(errText.trim() || `Failed to write ${absPath}`);
      }
      return;
    }

    const b64 = encodeBytesBase64(bytes);
    const res = await ctx.runExec(
      `
        set -e
        WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
        REL=${shQuote(relPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        resolve_root_realpath "$WORKSPACE_APP"
        if is_excluded_rel "$REL" || ! is_safe_contained_path "$WORKSPACE_APP" "$REL"; then
          echo "Unsafe workspace target path ($REL)" >&2
          exit 1
        fi
        case "$REL" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${REL%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$REL"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        (set -C; printf '%s' ${shQuote(b64)} | base64 -d > "$_tmp") && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `,
      "importExternalProjectWrite"
    );
    if (res.code !== 0) {
      throw new Error(res.stderr || `Failed to write ${absPath}`);
    }
  }

  async function writeImportedFilesBatch(batch) {
    if (!batch || batch.length === 0) return;
    const lines = [
      "set -e",
      `WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}`,
      WORKSPACE_SYNC_HELPERS_SH,
      `resolve_root_realpath "$WORKSPACE_APP"`,
    ];
    for (const item of batch) {
      const b64 = encodeBytesBase64(item.bytes);
      lines.push(`
        _rel=${shQuote(item.relPath)}
        if is_excluded_rel "$_rel" || ! is_safe_contained_path "$WORKSPACE_APP" "$_rel"; then
          echo "Unsafe workspace target path ($_rel)" >&2
          exit 1
        fi
        case "$_rel" in
          */*) ensure_dir_replacing_files "$WORKSPACE_APP" "\${_rel%/*}" ;;
        esac
        _dst="$WORKSPACE_APP/$_rel"
        if [ -L "$_dst" ] || [ -d "$_dst" ]; then
          echo "Refusing to overwrite symlink or directory ($_dst)" >&2
          exit 1
        fi
        _tmp="\${_dst}.phx_tmp.$$"
        rm -f -- "$_tmp"
        (set -C; printf '%s' ${shQuote(b64)} | base64 -d > "$_tmp") && mv -f -- "$_tmp" "$_dst" || { _rc=$?; rm -f -- "$_tmp"; exit "$_rc"; }
      `);
    }
    const res = await ctx.runExec(lines.join("\n"), "importExternalProjectWriteBatch");
    if (res.code !== 0) {
      throw new Error(res.stderr || "Failed to write imported repository files");
    }
  }

  async function _importExternalProjectInternal({
    slug,
    name = null,
    template = "git-repo",
    files = [],
    isPhoenix = false,
    rollbackTimeoutMs = 30000,
  } = {}) {
    ctx.assertNotDisposed("importExternalProject");
    if (ctx.state.remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL. Disconnect from the cluster first."
      );
    }
    if (!Array.isArray(files) || files.length === 0) {
      throw new Error("No files to import");
    }

    const validatedFiles = [];
    let importedMixExsText = null;
    for (const f of files) {
      const check = validateRelativeUploadPath(f?.relPath);
      if (!check.ok) {
        throw new Error(`Invalid imported file path (${check.reason})`);
      }
      if (isSyncExcludedRelPath(check.path)) {
        throw new Error(`Excluded workspace file path is not allowed (${check.path})`);
      }
      const bytes = f.bytes instanceof Uint8Array ? f.bytes : new Uint8Array(f.bytes || 0);
      if (check.path === "mix.exs" && bytes.byteLength <= MAX_INSPECT_FILE_BYTES) {
        try {
          importedMixExsText = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        } catch {}
      }
      validatedFiles.push({ relPath: check.path, bytes });
    }

    const prevProject = { ...ctx.state.activeProject };
    const prevWorkspaceInitOk = ctx.state.workspaceInitOk;
    const targetSlug = sanitizeSlug(slug || "git_repo");
    const targetName = String(name || targetSlug).slice(0, 80);
    const isSameSlugReimport = prevProject.slug === targetSlug;
    const backupNonce = `${Date.now()}_${Math.floor(Math.random() * 1e6)}`;
    const tempBackupDir = `/tmp/phx_import_backup_${backupNonce}`;
    const prevProjDir = ctx.getProjectDir(prevProject);
    const sameSlugOpfsBackupDir = `${prevProjDir}.import_bak_${backupNonce}`;

    let prevOtpApp = "demo";
    try {
      const prevInfo = await ctx.inspectProjectRepoInternal();
      if (prevInfo?.otpApp && OTP_APP_RE.test(prevInfo.otpApp)) {
        prevOtpApp = prevInfo.otpApp;
      }
    } catch {}

    let committed = false;
    let stoppedPhoenix = false;
    let hasTempBackup = false;
    let hasSameSlugOpfsBackup = false;

    try {
      if (ctx.state.opfsMounted && ctx.state.workspaceInitOk) {
        const snapRes = await ctx.syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
        if (snapRes?.skipped) {
          throw new Error(
            snapRes.reason || "Failed to snapshot current project before importing repository"
          );
        }
      }
      ctx.cancelPendingSync();

      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await ctx.checkpointSqliteViaRepo().catch(() => {});
      }

      ctx.emitServerState("restarting", `Importing ${targetName}...`);
      stoppedPhoenix = true;
      await ctx.stopPhoenixProcess();

      if (!ctx.state.opfsMounted) {
        const tmpBakRes = await ctx.runExec(
          `
          set -e
          WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
          BACKUP_DIR=${shQuote(tempBackupDir)}
          if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ]; then
            echo "Invalid workspace directory ($WORKSPACE_APP)" >&2
            exit 1
          fi
          rm -rf -- "$BACKUP_DIR"
          mkdir -p -- "$BACKUP_DIR"
          for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
            [ -e "$_entry" ] || [ -L "$_entry" ] || continue
            _base="$(basename -- "$_entry")"
            case "$_base" in
              _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
            esac
            cp -a -- "$_entry" "$BACKUP_DIR/$_base"
          done
        `,
          "importExternalProjectTempBackup"
        );
        if (tmpBakRes.code !== 0) {
          throw new Error(
            tmpBakRes.stderr || "Failed to back up workspace before repository import"
          );
        }
        hasTempBackup = true;
      }

      await ctx
        .runExec(buildSafeClearAppBuildSh("demo"), "importExternalProjectClearBuild")
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });
      if (prevOtpApp !== "demo") {
        await ctx
          .runExec(buildSafeClearAppBuildSh(prevOtpApp), "importExternalProjectClearBuild")
          .catch((err) => {
            if (err?.code === "WORKSPACE_DISPOSED") throw err;
          });
      }

      const clearRes = await ctx.runExec(
        `
        set -e
        WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
        if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ]; then
          echo "Invalid workspace directory ($WORKSPACE_APP)" >&2
          exit 1
        fi
        for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
          [ -e "$_entry" ] || [ -L "$_entry" ] || continue
          _base="$(basename -- "$_entry")"
          case "$_base" in
            _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
          esac
          rm -rf -- "$_entry"
        done
      `,
        "importExternalProjectClearWorkspace"
      );
      if (clearRes.code !== 0) {
        throw new Error(clearRes.stderr || "Failed to clear workspace before repository import");
      }

      const BATCH_MAX_FILES = 20;
      const BATCH_MAX_RAW_BYTES = 32 * 1024;
      let batch = [];
      let batchBytes = 0;

      for (const item of validatedFiles) {
        ctx.assertNotDisposed("importExternalProject");
        if (item.bytes.byteLength > BATCH_MAX_RAW_BYTES) {
          if (batch.length > 0) {
            await writeImportedFilesBatch(batch);
            batch = [];
            batchBytes = 0;
          }
          await writeImportedFileBytes(item.relPath, item.bytes);
        } else {
          if (
            batch.length >= BATCH_MAX_FILES ||
            batchBytes + item.bytes.byteLength > BATCH_MAX_RAW_BYTES
          ) {
            await writeImportedFilesBatch(batch);
            batch = [];
            batchBytes = 0;
          }
          batch.push(item);
          batchBytes += item.bytes.byteLength;
        }
      }
      if (batch.length > 0) {
        await writeImportedFilesBatch(batch);
      }

      const nextProject = {
        slug: targetSlug,
        name: targetName,
        template: String(template || (isPhoenix ? "git-phoenix" : "git-repo")).slice(0, 60),
        dbEngine: "sqlite",
        pgMajor: null,
        savedPgMajor: null,
        dbDeleted: false,
        customDbName: null,
        savedPgDbName: null,
        preferredClusterId: null,
      };

      let detectedRepo = null;
      if (isPhoenix) {
        detectedRepo = await ctx.inspectProjectRepoInternal().catch(() => null);
        if (detectedRepo?.adapter === "postgres") {
          nextProject.dbEngine = "postgres";
          nextProject.pgMajor = normalizePgMajor(
            prevProject.pgMajor ?? prevProject.savedPgMajor ?? ctx.bootedPgMajor,
            DEFAULT_PG_MAJOR
          );
          nextProject.savedPgMajor = null;
          if (isAllowedPostgresDbName(detectedRepo.devConfigDbName)) {
            const otherClaimed = ctx.state.opfsMounted
              ? await ctx.getOtherProjectClaimedDbNames(targetSlug).catch(() => null)
              : new Set();
            if (ctx.isCustomPgDbNamePermitted(detectedRepo.devConfigDbName, otherClaimed)) {
              nextProject.customDbName = detectedRepo.devConfigDbName;
              nextProject.savedPgDbName = detectedRepo.devConfigDbName;
            }
          }
        } else if (detectedRepo?.adapter === "sqlite" || detectedRepo?.otpApp === "demo") {
          const nextSqlitePath = ctx.getSqlitePath(nextProject);
          await ctx
            .runExec(
              `
            set -e
            mkdir -p ${shQuote(SQLITE_DIR)}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shQuote(nextSqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
              "importExternalProjectSqliteLink"
            )
            .catch(() => {});
        }
      }

      const parsedMixApp = importedMixExsText ? parseMixAppName(importedMixExsText) : null;
      const nextOtpApp = detectedRepo?.mixOtpApp || detectedRepo?.otpApp || parsedMixApp;
      if (
        nextOtpApp &&
        OTP_APP_RE.test(nextOtpApp) &&
        nextOtpApp !== "demo" &&
        nextOtpApp !== prevOtpApp
      ) {
        await ctx
          .runExec(
            buildSafeClearAppBuildSh(nextOtpApp),
            "importExternalProjectClearNextAppBuild"
          )
          .catch((err) => {
            if (err?.code === "WORKSPACE_DISPOSED") throw err;
          });
      }
      await ctx
        .runExec(buildSafeClearConsolidatedSh(), "importExternalProjectClearConsolidated")
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });

      ctx.state.activeProject = nextProject;
      ctx.state.manualPostgresMode = false;
      await ctx.writePhxEnvFile(nextProject);

      if (ctx.state.opfsMounted) {
        const nextProjDir = ctx.getProjectDir(nextProject);
        if (isSameSlugReimport) {
          const moveBakRes = await ctx.runExec(
            `
            set -e
            PROJ_DIR=${shQuote(nextProjDir)}
            PROJ_BAK=${shQuote(sameSlugOpfsBackupDir)}
            if [ -L "$PROJ_DIR" ] || [ -L "$PROJ_BAK" ]; then
              echo "Refusing symlinked project backup path" >&2
              exit 1
            fi
            rm -rf -- "$PROJ_BAK"
            if [ -d "$PROJ_DIR" ]; then
              mv -- "$PROJ_DIR" "$PROJ_BAK"
            fi
          `,
            "importExternalProjectSameSlugOpfsBackup"
          );
          if (moveBakRes.code !== 0) {
            throw new Error(
              moveBakRes.stderr || "Failed to preserve existing OPFS project before re-import"
            );
          }
          hasSameSlugOpfsBackup = true;
        } else {
          await ctx
            .runExec(
              `
            PROJ_DIR=${shQuote(nextProjDir)}
            if [ -d "$PROJ_DIR" ] && [ ! -L "$PROJ_DIR" ]; then
              if [ ! -L "$PROJ_DIR/.opfs_deps" ]; then rm -rf -- "$PROJ_DIR/.opfs_deps"; fi
              if [ ! -L "$PROJ_DIR/.opfs_build" ]; then rm -rf -- "$PROJ_DIR/.opfs_build"; fi
            fi
          `,
              "importExternalProjectResetCache"
            )
            .catch(() => {});
        }

        await ctx.syncWorkspaceToOpfsInternal(null, { forceFullSync: true });
        await ctx.persistActiveProjectMeta(nextProject);
      }

      let pgWarning = null;
      if (nextProject.dbEngine === "postgres") {
        try {
          const pgStartRes = await ctx.startPostgresInternal({
            dbName: ctx.getDbName(nextProject),
            ensureDb: true,
            pgMajor: nextProject.pgMajor,
          });
          if (pgStartRes?.pgMajor && nextProject.pgMajor !== pgStartRes.pgMajor) {
            nextProject.pgMajor = normalizePgMajor(pgStartRes.pgMajor, nextProject.pgMajor);
            ctx.state.activeProject = { ...ctx.state.activeProject, pgMajor: nextProject.pgMajor };
            if (ctx.state.opfsMounted) {
              await ctx.persistActiveProjectMeta(ctx.state.activeProject).catch(() => {});
            }
          }
        } catch (pgErr) {
          if (pgErr?.code === "WORKSPACE_DISPOSED") throw pgErr;
          pgWarning = pgErr?.message || String(pgErr);
          ctx.log(`PostgreSQL auto-start after repository import skipped (${pgWarning})`);
        }
      }

      committed = true;
      ctx.state.workspaceInitOk = true;
      const db = await ctx.inspectDatabaseInternal().catch(() => null);
      if (!isPhoenix) {
        ctx.emitServerState("ready", "Non-Phoenix repository imported");
      }
      return {
        ok: true,
        project: { ...ctx.state.activeProject },
        fileCount: validatedFiles.length,
        detectedRepo,
        db,
        pgWarning,
      };
    } catch (err) {
      if (!committed && !ctx.isControllerDisposed()) {
        if (stoppedPhoenix) {
          await ctx.stopPhoenixProcess().catch(() => {});
        }
        ctx.state.activeProject = prevProject;
        let rollbackFailed = false;
        let rollbackErrorMsg = "";
        if (ctx.state.opfsMounted) {
          try {
            if (hasSameSlugOpfsBackup) {
              const restoreBakRes = await ctx.runExec(
                `
                set -e
                PROJ_DIR=${shQuote(prevProjDir)}
                PROJ_BAK=${shQuote(sameSlugOpfsBackupDir)}
                if [ -d "$PROJ_BAK" ] && [ ! -L "$PROJ_BAK" ]; then
                  if [ -L "$PROJ_DIR" ]; then
                    echo "Refusing symlinked project directory during rollback" >&2
                    exit 1
                  fi
                  rm -rf -- "$PROJ_DIR"
                  mv -- "$PROJ_BAK" "$PROJ_DIR"
                fi
              `,
                "importExternalProjectRestoreSameSlugBackup"
              );
              if (restoreBakRes.code !== 0) {
                throw new Error(
                  restoreBakRes.stderr || "Failed to restore previous OPFS project directory"
                );
              }
              hasSameSlugOpfsBackup = false;
            }
            await ctx.restoreWorkspaceFromProjectOpfs(prevProject);
            ctx.state.workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            ctx.state.workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            ctx.log(`Repository import rollback restore failed (${rollbackErrorMsg})`);
          }
        } else if (hasTempBackup) {
          try {
            const tmpRestoreRes = await ctx.runExec(
              `
              set -e
              WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
              BACKUP_DIR=${shQuote(tempBackupDir)}
              if [ -L "$WORKSPACE_APP" ] || [ ! -d "$WORKSPACE_APP" ] || [ ! -d "$BACKUP_DIR" ] || [ -L "$BACKUP_DIR" ]; then
                echo "Invalid rollback backup directory" >&2
                exit 1
              fi
              for _entry in "$WORKSPACE_APP"/* "$WORKSPACE_APP"/.[!.]* "$WORKSPACE_APP"/..?*; do
                [ -e "$_entry" ] || [ -L "$_entry" ] || continue
                _base="$(basename -- "$_entry")"
                case "$_base" in
                  _build|deps|mnt|.opfs_deps|.opfs_build) continue ;;
                esac
                rm -rf -- "$_entry"
              done
              for _bak in "$BACKUP_DIR"/* "$BACKUP_DIR"/.[!.]* "$BACKUP_DIR"/..?*; do
                [ -e "$_bak" ] || [ -L "$_bak" ] || continue
                _base="$(basename -- "$_bak")"
                cp -a -- "$_bak" "$WORKSPACE_APP/$_base"
              done
            `,
              "importExternalProjectTempRollbackRestore"
            );
            if (tmpRestoreRes.code !== 0) {
              throw new Error(
                tmpRestoreRes.stderr || "Failed to restore temporary workspace backup"
              );
            }
            ctx.state.workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            ctx.state.workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            ctx.log(`Repository import temporary rollback restore failed (${rollbackErrorMsg})`);
          }
        } else {
          ctx.state.workspaceInitOk = prevWorkspaceInitOk;
        }
        await ctx.persistActiveProjectMeta(prevProject).catch(() => {});
        await ctx.writePhxEnvFile(prevProject).catch(() => {});
        let startedRollbackSup = false;
        if (prevProject.template !== "git-repo") {
          try {
            await ctx.startPhoenixSupervisor({ needCompile: true });
            startedRollbackSup = true;
          } catch {
            await ctx
              .runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "importExternalProjectRollbackCleanup")
              .catch(() => {});
          }
        }
        if (rollbackFailed) {
          ctx.emitServerState(
            "error",
            rollbackErrorMsg || err?.message || "Failed to roll back repository import"
          );
        } else if (startedRollbackSup && !ctx.isControllerDisposed()) {
          const rbReady = await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rbReady?.ok &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !ctx.isControllerDisposed()
          ) {
            await ctx.pauseAndUnlinkDeletedSqlite(
              prevProject,
              "importExternalProjectRollbackSqliteCleanup"
            );
          }
          ctx.emitServerState(
            rbReady?.ok ? "ready" : "error",
            rbReady?.ok ? "Phoenix recovered" : err?.message || "Repository import failed"
          );
        } else if (prevProject.template === "git-repo") {
          ctx.emitServerState("ready", "Non-Phoenix repository recovered");
        } else {
          ctx.emitServerState("error", err?.message || "Repository import failed");
        }
      }
      throw err;
    } finally {
      if (hasTempBackup && !ctx.isControllerDisposed()) {
        await ctx
          .runExec(`rm -rf -- ${shQuote(tempBackupDir)}`, "importExternalProjectCleanupTempBackup")
          .catch(() => {});
      }
      if (committed && hasSameSlugOpfsBackup && !ctx.isControllerDisposed()) {
        await ctx
          .runExec(
            `rm -rf -- ${shQuote(sameSlugOpfsBackupDir)}`,
            "importExternalProjectCleanupSameSlugBackup"
          )
          .catch(() => {});
      }
    }
  }

  return { _importExternalProjectInternal };
}
