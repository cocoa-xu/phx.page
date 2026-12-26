// Multi-project metadata persistence, preferredClusterId binding,
// project listing, and transactional project switching with rollback.

import { buildResetDriftedBaseDepsSh, buildSafeClearAppBuildSh } from "./posix_sync_sh.js";
import {
  ACTIVE_PROJECT_JSON,
  CLUSTER_ID_RE,
  DEFAULT_PG_MAJOR,
  DEFAULT_PROJECT,
  OTP_APP_RE,
  PHX_RESTART_FLAG,
  PROJECTS_ROOT,
  SLUG_RE,
  WORKSPACE_APP_DIR,
  isAllowedPostgresDbName,
  normalizePgMajor,
  parsePgMajor,
  sanitizePreferredClusterId,
  sanitizeSlug,
  shQuote,
} from "./validators.js";

export function createProjectSwitch(ctx) {
  async function persistActiveProjectMeta(project = ctx.state.activeProject) {
    ctx.assertNotDisposed("persistActiveProjectMeta");
    const nextSlug = sanitizeSlug(project.slug);
    const dbEngine = project.dbEngine === "postgres" ? "postgres" : "sqlite";
    const pgMajor =
      dbEngine === "postgres"
        ? normalizePgMajor(project.pgMajor ?? project.savedPgMajor ?? ctx.bootedPgMajor, DEFAULT_PG_MAJOR)
        : null;
    const savedPgMajor =
      dbEngine === "sqlite" ? parsePgMajor(project.savedPgMajor ?? project.pgMajor) : null;
    const customDbName =
      dbEngine === "postgres" && isAllowedPostgresDbName(project.customDbName)
        ? project.customDbName
        : null;
    const savedPgDbName = isAllowedPostgresDbName(project.savedPgDbName)
      ? project.savedPgDbName
      : null;
    const hasExplicitPreferredClusterId = Object.prototype.hasOwnProperty.call(
      project,
      "preferredClusterId"
    );
    const preferredClusterId = sanitizePreferredClusterId(
      hasExplicitPreferredClusterId
        ? project.preferredClusterId
        : nextSlug === ctx.state.activeProject.slug
          ? ctx.state.activeProject.preferredClusterId
          : null
    );
    const clean = {
      slug: nextSlug,
      name: String(project.name || project.slug || "Project").slice(0, 80),
      template: String(project.template || "example-sqlite"),
      dbEngine,
      ...(pgMajor ? { pgMajor } : {}),
      ...(savedPgMajor ? { savedPgMajor } : {}),
      dbDeleted: Boolean(project.dbDeleted),
      ...(customDbName ? { customDbName } : {}),
      ...(savedPgDbName ? { savedPgDbName } : {}),
      ...(preferredClusterId ? { preferredClusterId } : {}),
    };
    if (
      ctx.state.remoteClusterPg &&
      ctx.state.preRemotePgBackup?.prevProject &&
      clean.slug === sanitizeSlug(ctx.state.preRemotePgBackup.prevProject.slug) &&
      clean.dbEngine === "postgres" &&
      ctx.state.preRemotePgBackup.prevProject.dbEngine !== "postgres"
    ) {
      ctx.log(
        "Skipping OPFS active_project.json write for ephemeral remote cluster PostgreSQL state"
      );
      return ctx.state.activeProject;
    }
    if (!ctx.state.opfsMounted) {
      ctx.state.activeProject = {
        ...clean,
        pgMajor,
        savedPgMajor,
        customDbName,
        savedPgDbName,
        preferredClusterId,
      };
      return ctx.state.activeProject;
    }
    const serialized = JSON.stringify(clean, null, 2) + "\n";
    await ctx.writeGuestTextFile(ACTIVE_PROJECT_JSON, serialized);
    ctx.assertNotDisposed("persistActiveProjectMeta");
    ctx.state.activeProject = {
      ...clean,
      pgMajor,
      savedPgMajor,
      customDbName,
      savedPgDbName,
      preferredClusterId,
    };
    await ctx
      .writeGuestTextFile(`${ctx.getProjectDir(clean)}/.phx_project.json`, serialized)
      .catch(() => {});
    await ctx.runExec("sync 2>/dev/null || true", "syncProjectMeta").catch(() => {});
    return ctx.state.activeProject;
  }

  async function _setPreferredClusterIdInternal(clusterId) {
    ctx.assertNotDisposed("setPreferredClusterId");
    let normalized = null;
    if (clusterId !== null && clusterId !== undefined && clusterId !== "") {
      if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId.trim())) {
        return {
          ok: false,
          persisted: false,
          reason: "invalid_cluster_id",
          preferredClusterId: sanitizePreferredClusterId(
            ctx.state.activeProject.preferredClusterId
          ),
        };
      }
      normalized = clusterId.trim();
    }

    const activeProject = ctx.state.activeProject;
    const isRemotePgWriteSkipped = Boolean(
      ctx.state.remoteClusterPg &&
        ctx.state.preRemotePgBackup?.prevProject &&
        sanitizeSlug(activeProject.slug) ===
          sanitizeSlug(ctx.state.preRemotePgBackup.prevProject.slug) &&
        activeProject.dbEngine === "postgres" &&
        ctx.state.preRemotePgBackup.prevProject.dbEngine !== "postgres"
    );
    if (isRemotePgWriteSkipped) {
      ctx.state.activeProject = { ...activeProject, preferredClusterId: normalized };
      if (ctx.state.preRemotePgBackup?.prevProject) {
        ctx.state.preRemotePgBackup.prevProject = {
          ...ctx.state.preRemotePgBackup.prevProject,
          preferredClusterId: normalized,
        };
      }
      return {
        ok: true,
        persisted: false,
        reason: "remote_cluster_pg",
        preferredClusterId: normalized,
      };
    }

    if (!ctx.state.opfsMounted) {
      ctx.state.activeProject = { ...activeProject, preferredClusterId: normalized };
      return {
        ok: true,
        persisted: false,
        reason: "opfs_unmounted",
        preferredClusterId: normalized,
      };
    }

    try {
      await persistActiveProjectMeta({
        ...ctx.state.activeProject,
        preferredClusterId: normalized,
      });
      return {
        ok: true,
        persisted: true,
        reason: null,
        preferredClusterId: normalized,
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      return {
        ok: false,
        persisted: false,
        reason: err?.message || "Failed to persist project cluster binding",
        preferredClusterId: sanitizePreferredClusterId(
          ctx.state.activeProject.preferredClusterId
        ),
      };
    }
  }

  async function listProjects() {
    const res = await ctx.runExec(
      `
      mkdir -p ${shQuote(PROJECTS_ROOT)}
      ls -1 ${shQuote(PROJECTS_ROOT)} 2>/dev/null | sort
    `,
      "listProjects"
    );
    const slugs = (res.stdout || "")
      .split("\n")
      .map((s) => s.trim())
      .filter((s) => SLUG_RE.test(s));
    return slugs.map((slug) => ({
      slug,
      active: slug === ctx.state.activeProject.slug,
    }));
  }

  async function _switchProjectInternal(
    slug,
    { restart = true, onOutput = null, rollbackTimeoutMs = 30000 } = {}
  ) {
    ctx.assertNotDisposed("switchProject");
    if (ctx.state.remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL. Disconnect from the cluster first."
      );
    }
    const prevProject = { ...ctx.state.activeProject };
    const prevWorkspaceInitOk = ctx.state.workspaceInitOk;
    const targetSlug = sanitizeSlug(slug);
    if (ctx.state.opfsMounted && ctx.state.workspaceInitOk) {
      const snapRes = await ctx.syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
      if (snapRes?.skipped) {
        throw new Error(snapRes.reason || "Failed to snapshot current project before switching");
      }
    }
    ctx.cancelPendingSync();

    let targetMeta = {
      slug: targetSlug,
      name: targetSlug === DEFAULT_PROJECT.slug ? DEFAULT_PROJECT.name : targetSlug,
      template: "example-sqlite",
      dbEngine: "sqlite",
      pgMajor: null,
      savedPgMajor: null,
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: null,
      preferredClusterId: null,
    };
    const targetMetaPath = `${PROJECTS_ROOT}/${targetSlug}/.phx_project.json`;
    const metaRead = await ctx.runExec(
      `if [ -f ${shQuote(targetMetaPath)} ] && [ ! -L ${shQuote(targetMetaPath)} ]; then cat ${shQuote(targetMetaPath)} 2>/dev/null || true; fi`,
      "switchProject"
    );
    if (metaRead.stdout && metaRead.stdout.trim()) {
      try {
        const parsed = JSON.parse(metaRead.stdout.trim());
        const parsedEngine = parsed.dbEngine === "postgres" ? "postgres" : "sqlite";
        const parsedPgMajor =
          parsedEngine === "postgres" ? parsePgMajor(parsed.pgMajor) : null;
        const parsedSavedPgMajor =
          parsedEngine === "sqlite"
            ? parsePgMajor(parsed.savedPgMajor ?? parsed.pgMajor)
            : null;
        const parsedCustomDb =
          parsedEngine === "postgres" && isAllowedPostgresDbName(parsed.customDbName)
            ? parsed.customDbName
            : null;
        const parsedSavedPgDb = isAllowedPostgresDbName(parsed.savedPgDbName)
          ? parsed.savedPgDbName
          : null;
        const parsedPreferredClusterId = sanitizePreferredClusterId(parsed.preferredClusterId);
        targetMeta = {
          slug: targetSlug,
          name: String(parsed.name || targetMeta.name).slice(0, 80),
          template: String(parsed.template || targetMeta.template),
          dbEngine: parsedEngine,
          pgMajor: parsedPgMajor,
          savedPgMajor: parsedSavedPgMajor,
          dbDeleted: Boolean(parsed.dbDeleted),
          customDbName: parsedCustomDb,
          savedPgDbName: parsedSavedPgDb,
          preferredClusterId: parsedPreferredClusterId,
        };
      } catch {}
    }

    let switched = false;
    let stoppedPhoenix = false;
    try {
      stoppedPhoenix = true;
      await ctx.stopPhoenixProcess();
      await ctx.runExec(buildSafeClearAppBuildSh("demo"), "switchProject").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      await ctx
        .runExec(buildResetDriftedBaseDepsSh(), "switchProjectResetDriftedDeps")
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });
      const initRes = await ctx.initOpfsWorkspaceInternal({
        callerManagesRollback: true,
        targetProjectOverride: targetMeta,
      });
      if (restart && !initRes.isNonPhoenixRepo) {
        const restartRes = await ctx.restartPhoenixInternal({
          fetchDeps: initRes.mixExsChanged,
          needCompile: true,
          skipStop: true,
          callerManagesRollback: true,
          onOutput,
        });
        if (!restartRes?.ok) {
          const restartErr = new Error(
            restartRes?.nifHint || restartRes?.error || "Failed to start target project"
          );
          restartErr.restart = restartRes;
          throw restartErr;
        }
        await persistActiveProjectMeta(ctx.state.activeProject);
        if (initRes.mixExsChanged) {
          const swRepo = await ctx.inspectProjectRepoInternal().catch(() => null);
          const swAppName =
            swRepo?.mixOtpApp && OTP_APP_RE.test(swRepo.mixOtpApp)
              ? swRepo.mixOtpApp
              : swRepo?.otpApp && OTP_APP_RE.test(swRepo.otpApp)
                ? swRepo.otpApp
                : "demo";
          await ctx.persistExtraDepsToOpfs({ appName: swAppName }).catch(() => {});
        }
        switched = true;
        return { ...initRes, project: { ...ctx.state.activeProject }, restart: restartRes };
      }
      if (initRes.isNonPhoenixRepo) {
        await persistActiveProjectMeta(ctx.state.activeProject);
        switched = true;
        ctx.emitServerState("ready", "Non-Phoenix repository restored");
        return { ...initRes, project: { ...ctx.state.activeProject } };
      }
      await ctx.startPhoenixSupervisor({ needCompile: true });
      if (
        ctx.state.activeProject.dbEngine === "sqlite" &&
        ctx.state.activeProject.dbDeleted &&
        !ctx.isControllerDisposed()
      ) {
        await ctx.enforceDeletedSqliteAfterBoot(
          ctx.state.activeProject,
          Math.min(rollbackTimeoutMs, 25000),
          "switchProjectNoRestartDeletedDbCleanup"
        );
      }
      await persistActiveProjectMeta(ctx.state.activeProject);
      switched = true;
      ctx.emitServerState("ready", "Running");
      return { ...initRes, project: { ...ctx.state.activeProject } };
    } catch (err) {
      if (!switched && !ctx.isControllerDisposed()) {
        if (stoppedPhoenix) {
          await ctx.stopPhoenixProcess().catch(() => {});
        }
        ctx.state.activeProject = prevProject;
        let rollbackFailed = false;
        let rollbackErrorMsg = "";
        if (ctx.state.opfsMounted) {
          try {
            await ctx.restoreWorkspaceFromProjectOpfs(prevProject);
            ctx.state.workspaceInitOk = prevWorkspaceInitOk;
          } catch (rbErr) {
            if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
            ctx.state.workspaceInitOk = false;
            rollbackFailed = true;
            rollbackErrorMsg = rbErr?.message || String(rbErr);
            ctx.log(`Project switch rollback restore failed (${rollbackErrorMsg})`);
          }
        } else {
          ctx.state.workspaceInitOk = prevWorkspaceInitOk;
        }
        const prevSqlitePath = ctx.getSqlitePath(prevProject);
        if (prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
          await ctx
            .runExec(
              `
            rm -f ${shQuote(prevSqlitePath)} ${shQuote(prevSqlitePath + "-wal")} ${shQuote(prevSqlitePath + "-shm")} ${shQuote(prevSqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
              "switchProjectRollbackDeletedDbPreClean"
            )
            .catch(() => {});
        }
        await persistActiveProjectMeta(prevProject).catch(() => {});
        await ctx.writePhxEnvFile(prevProject).catch(() => {});
        if (prevProject.dbEngine === "postgres") {
          await ctx
            .startPostgresInternal({
              dbName: ctx.getDbName(prevProject),
              ensureDb: !prevProject.dbDeleted,
              pgMajor: prevProject.pgMajor,
            })
            .catch(() => {});
        }
        let rollbackReady = { ok: false };
        let startedRollbackSup = false;
        try {
          await ctx.startPhoenixSupervisor({ needCompile: true });
          startedRollbackSup = true;
        } catch {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "switchProjectCleanup").catch(() => {});
        }
        if (startedRollbackSup && !ctx.isControllerDisposed()) {
          rollbackReady = await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rollbackReady?.ok &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !ctx.isControllerDisposed()
          ) {
            await ctx.pauseAndUnlinkDeletedSqlite(
              prevProject,
              "switchProjectRollbackDeletedDbCleanup"
            );
          }
        }
        if (rollbackFailed) {
          ctx.emitServerState(
            "error",
            rollbackErrorMsg || err?.message || "Failed to roll back project switch"
          );
        } else {
          ctx.emitServerState(
            rollbackReady?.ok ? "ready" : "error",
            rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Failed to switch project"
          );
        }
      }
      throw err;
    }
  }

  return {
    persistActiveProjectMeta,
    _setPreferredClusterIdInternal,
    listProjects,
    _switchProjectInternal,
  };
}
