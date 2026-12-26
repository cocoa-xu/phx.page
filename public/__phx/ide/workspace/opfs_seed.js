// OPFS workspace persistence bootstrap (`initOpfsWorkspace`): atomic first-visit
// seeding, return-visit restore, empty-OPFS PG self-heal, Repo/DB engine
// reconciliation, and hot Demo.Repo rebind without BEAM restarts.

import { canDeferClusterPg, getActiveBootPgDeferral } from "./cluster_pg_phase.js";
import { buildOpfsPrepSh, buildOpfsSeedOrRestoreSh, buildTempSqliteInitSh } from "./opfs_seed_sh.js";
import { buildSafeClearAppBuildSh, buildSafeSqliteLinkScript } from "./posix_sync_sh.js";
import {
  DEFAULT_PG_MAJOR, DEFAULT_PROJECT, OTP_APP_RE, PHX_RESTART_FLAG, WORKSPACE_APP_DIR,
  isAllowedPostgresDbName, normalizePgMajor, parsePgMajor, sanitizePreferredClusterId, sanitizeSlug, shQuote,
} from "./validators.js";

export function setNextOpfsPgDeferralHint() {}

export function createOpfsSeeder(ctx) {
  async function _initOpfsWorkspaceInternal(options = {}) {
    ctx.assertNotDisposed("initOpfsWorkspace");
    const {
      callerManagesRollback = false,
      targetProjectOverride = null,
      prebootPgMajor = null,
      requestedPgMajor = null,
    } = options || {};
    if (!callerManagesRollback) {
      ctx.state.workspaceInitOk = false;
    }
    ctx.log("Initializing OPFS persistent workspace on /data...");

    const prep = await ctx.runExec(buildOpfsPrepSh(), "initOpfsWorkspace");
    if (prep.code !== 0) {
      throw new Error(prep.stderr || "Failed to initialize /data OPFS directories");
    }

    let prepStdout = String(prep.stdout || "");
    let rawMounted = true;
    const opfsMountMatch = /^OPFS_MOUNTED=([01])\s*$/m.exec(prepStdout);
    if (opfsMountMatch) {
      rawMounted = opfsMountMatch[1] === "1";
      prepStdout = prepStdout.replace(/^OPFS_MOUNTED=[01]\r?\n?/m, "");
    }
    ctx.state.opfsMounted = Boolean(rawMounted && ctx.checkDataDiskPersistent());

    let parsedMeta = null;
    if (ctx.state.opfsMounted && prepStdout && prepStdout.trim()) {
      try {
        parsedMeta = JSON.parse(prepStdout.trim());
      } catch {
        parsedMeta = null;
      }
    }

    const sourceMeta =
      targetProjectOverride && typeof targetProjectOverride === "object"
        ? targetProjectOverride
        : parsedMeta;

    const initialSlug = sanitizeSlug(sourceMeta?.slug || DEFAULT_PROJECT.slug);
    const initialEngine =
      sourceMeta?.dbEngine === "postgres" ||
      ((!ctx.state.opfsMounted || !sourceMeta?.dbEngine) && ctx.bootedEngine === "postgres")
        ? "postgres"
        : "sqlite";
    let initialCustomDbName =
      initialEngine === "postgres" && isAllowedPostgresDbName(sourceMeta?.customDbName)
        ? sourceMeta.customDbName
        : null;
    let initialSavedPgDbName = isAllowedPostgresDbName(sourceMeta?.savedPgDbName)
      ? sourceMeta.savedPgDbName
      : null;
    const initialPreferredClusterId = sanitizePreferredClusterId(sourceMeta?.preferredClusterId);
    const bootPgCtx = ctx.state.bootPgContext || null;
    const fallbackPgMajor =
      parsePgMajor(prebootPgMajor) ??
      parsePgMajor(bootPgCtx?.prebootPgMajor) ??
      parsePgMajor(ctx.bootedPgMajor) ??
      DEFAULT_PG_MAJOR;
    const reqPgMajor = parsePgMajor(requestedPgMajor) ?? parsePgMajor(bootPgCtx?.requestedPgMajor);
    const metaPgMajor = parsePgMajor(sourceMeta?.pgMajor);
    const metaSavedPgMajor = parsePgMajor(sourceMeta?.savedPgMajor);

    let legacyPg17Detected = null;
    const detectLegacyPg17 = async () => {
      if (legacyPg17Detected !== null) return legacyPg17Detected;
      if (!ctx.state.opfsMounted) return (legacyPg17Detected = false);
      const probe = await ctx
        .runExec('[ -f /data/databases/postgres/17/main/PG_VERSION ] && echo PG17_LEGACY=1 || true', "detectLegacyPg17")
        .catch(() => ({ stdout: "" }));
      return (legacyPg17Detected = String(probe?.stdout || "").includes("PG17_LEGACY=1"));
    };

    let initialPgMajor = null;
    let initialSavedPgMajor = null;
    if (initialEngine === "postgres") {
      initialPgMajor =
        metaPgMajor !== null
          ? metaPgMajor
          : ctx.state.opfsMounted && sourceMeta?.dbEngine === "postgres"
            ? (await detectLegacyPg17()) ? 17 : fallbackPgMajor
            : reqPgMajor ?? metaSavedPgMajor ?? fallbackPgMajor;
    } else {
      initialSavedPgMajor = metaSavedPgMajor ?? metaPgMajor ?? null;
    }

    let cachedOtherClaimedDbs;
    let hasCachedOtherClaimedDbs = false;
    const loadOtherClaimedDbs = async (slug) => {
      if (hasCachedOtherClaimedDbs) return cachedOtherClaimedDbs;
      cachedOtherClaimedDbs = await ctx.getOtherProjectClaimedDbNames(slug);
      hasCachedOtherClaimedDbs = true;
      return cachedOtherClaimedDbs;
    };

    let claimedLookupFailed = false;
    if (ctx.state.opfsMounted && (initialCustomDbName || initialSavedPgDbName)) {
      const otherClaimed = await loadOtherClaimedDbs(initialSlug);
      if (otherClaimed === null) {
        claimedLookupFailed = true;
        ctx.log("Project DB claim lookup failed during init, keeping custom DB names cleared in memory");
      }
      if (initialCustomDbName && !ctx.isCustomPgDbNamePermitted(initialCustomDbName, otherClaimed)) {
        initialCustomDbName = null;
      }
      if (initialSavedPgDbName && !ctx.isCustomPgDbNamePermitted(initialSavedPgDbName, otherClaimed)) {
        initialSavedPgDbName = null;
      }
    }

    ctx.state.manualPostgresMode = false;
    ctx.state.activeProject = {
      slug: initialSlug,
      name: String(sourceMeta?.name || DEFAULT_PROJECT.name).slice(0, 80),
      template: String(sourceMeta?.template || DEFAULT_PROJECT.template),
      dbEngine: initialEngine,
      pgMajor: initialPgMajor,
      savedPgMajor: initialSavedPgMajor,
      dbDeleted: Boolean(sourceMeta?.dbDeleted),
      customDbName: initialCustomDbName,
      savedPgDbName: initialSavedPgDbName,
      preferredClusterId: initialPreferredClusterId,
    };
    const activePgLabel = () =>
      `PostgreSQL ${normalizePgMajor(ctx.state.activeProject.pgMajor ?? fallbackPgMajor, DEFAULT_PG_MAJOR)}`;

    if (!ctx.state.opfsMounted) {
      ctx.log("Running in temporary memory mode without mounted OPFS on /data");
    }

    const bootedEngine = ctx.bootedEngine;
    const projDir = ctx.getProjectDir(ctx.state.activeProject);
    const sqlitePath = ctx.getSqlitePath(ctx.state.activeProject);
    const dbDeletedFlag = ctx.state.activeProject.dbDeleted ? "1" : "0";
    const isNonPhoenixRepo = ctx.state.activeProject.template === "git-repo";
    const isNonDefaultTemplate = ctx.state.activeProject.template !== DEFAULT_PROJECT.template;
    const shouldStopBeforeRestore =
      ctx.state.activeProject.dbEngine !== bootedEngine || isNonDefaultTemplate;

    await ctx.writePhxEnvFile(ctx.state.activeProject);

    let repoPaused = false, stoppedPhoenixForSqlite = false, stoppedPhoenixBeforeRestore = false;
    let wipedDemoBuild = false, dbRebound = false, syncRes;
    let restoredExisting = false, mixExsChanged = false, mixFilesChanged = false;
    let configChanged = false, codeChanged = false, supervisionChanged = false;
    let appBuildCached = false, detectedPostgresRepo = false, reconciledToSqlite = false;

    try {
      if (callerManagesRollback) {
        stoppedPhoenixBeforeRestore = true;
      } else if (shouldStopBeforeRestore) {
        ctx.log(
          `Stopping Phoenix before workspace restore (engine=${ctx.state.activeProject.dbEngine}, template=${ctx.state.activeProject.template})...`
        );
        if (isNonPhoenixRepo) {
          ctx.emitServerState("restarting", "Stopping snapshot server", {
            title: "Restoring repository workspace",
            steps: ["Stop snapshot server", "Restore repository files"],
            activeIndex: 0,
          });
        } else if (ctx.state.activeProject.dbEngine === "postgres") {
          const pgLbl = activePgLabel();
          ctx.emitServerState("restarting", "Stopping snapshot server", {
            title: `Restoring ${pgLbl} workspace`,
            steps: ["Stop snapshot server", `Start ${pgLbl}`, "Start Phoenix server"],
            activeIndex: 0,
          });
        } else {
          ctx.emitServerState("restarting", "Stopping snapshot server", {
            title: "Restoring workspace",
            steps: ["Stop snapshot server", "Restore workspace files", "Start Phoenix server"],
            activeIndex: 0,
          });
        }
        stoppedPhoenixBeforeRestore = true;
        await ctx.stopPhoenixProcess();
      } else if (ctx.state.activeProject.dbEngine === "sqlite") {
        const pauseRes = await ctx.pauseDemoRepo().catch(() => ({ ok: false }));
        ctx.assertNotDisposed("initOpfsWorkspace");
        repoPaused = Boolean(pauseRes?.ok);
        if (!repoPaused) {
          ctx.log("Demo.Repo pause unavailable, stopping Phoenix before SQLite workspace swap...");
          stoppedPhoenixForSqlite = true;
          await ctx.stopPhoenixProcess();
        }
      }

      if (!ctx.state.opfsMounted) {
        if (ctx.state.activeProject.dbEngine === "sqlite") {
          const tempSqliteRes = await ctx.runExec(
            buildTempSqliteInitSh({ sqlitePath, bootedEngine, dbDeletedFlag }),
            "initOpfsWorkspaceTemporarySqlite"
          );
          if (tempSqliteRes.code !== 0) {
            throw new Error(tempSqliteRes.stderr || "Failed to initialize temporary SQLite path");
          }
        }
        restoredExisting = false;
      } else {
        syncRes = await ctx.runExec(
          buildOpfsSeedOrRestoreSh({
            projDir,
            sqlitePath,
            engine: ctx.state.activeProject.dbEngine,
            bootedEngine,
            stoppedPhoenixBeforeRestore,
            dbDeletedFlag,
            isNonDefaultTemplate,
            isNonPhoenixRepo,
          }),
          "initOpfsWorkspace"
        );
        if (syncRes.code !== 0) {
          throw new Error(syncRes.stderr || "Failed to initialize or restore OPFS project");
        }

        restoredExisting = syncRes.stdout.includes("MODE=RESTORED");
        mixExsChanged = syncRes.stdout.includes("MIX_CHANGED=1");
        mixFilesChanged = syncRes.stdout.includes("MIX_FILES_CHANGED=1");
        configChanged = syncRes.stdout.includes("CONFIG_CHANGED=1");
        codeChanged = syncRes.stdout.includes("CODE_CHANGED=1");
        supervisionChanged =
          syncRes.stdout.includes("SUPERVISION_CHANGED=1") || isNonDefaultTemplate;
        appBuildCached =
          restoredExisting &&
          syncRes.stdout.includes("APP_BUILD_HIT=1") &&
          !mixExsChanged;
      }

      if (supervisionChanged || stoppedPhoenixBeforeRestore) {
        if (!stoppedPhoenixBeforeRestore && !stoppedPhoenixForSqlite) {
          ctx.log("Supervision tree or module structure changed, stopping Phoenix before clean rebuild...");
          stoppedPhoenixBeforeRestore = true;
          await ctx.stopPhoenixProcess();
        }
        if (!appBuildCached) {
          wipedDemoBuild = true;
          await ctx
            .runExec(buildSafeClearAppBuildSh("demo"), "initOpfsWorkspaceCleanBuild")
            .catch((err) => {
              if (err?.code === "WORKSPACE_DISPOSED") throw err;
            });
        }
      }

      const detectedRepo = await ctx.inspectProjectRepoInternal().catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        return null;
      });
      if (
        wipedDemoBuild &&
        detectedRepo?.mixOtpApp &&
        detectedRepo.mixOtpApp !== "demo" &&
        OTP_APP_RE.test(detectedRepo.mixOtpApp)
      ) {
        await ctx
          .runExec(
            buildSafeClearAppBuildSh(detectedRepo.mixOtpApp),
            "initOpfsWorkspaceCleanCustomAppBuild"
          )
          .catch((err) => {
            if (err?.code === "WORKSPACE_DISPOSED") throw err;
          });
      }

      if (detectedRepo && detectedRepo.adapter === "postgres") {
        detectedPostgresRepo = true;
        const otpAppMatches = Boolean(
          detectedRepo.mixOtpApp &&
            detectedRepo.otpApp &&
            detectedRepo.repoOtpApp &&
            detectedRepo.mixOtpApp === detectedRepo.otpApp &&
            detectedRepo.mixOtpApp === detectedRepo.repoOtpApp
        );
        let nextCustomDbName = isAllowedPostgresDbName(ctx.state.activeProject.customDbName)
          ? ctx.state.activeProject.customDbName
          : null;
        if (detectedRepo.hasDevRepoStanza) {
          if (
            !detectedRepo.devConfigUsesEnv &&
            otpAppMatches &&
            isAllowedPostgresDbName(detectedRepo.devConfigDbName)
          ) {
            const otherClaimed = await loadOtherClaimedDbs(ctx.state.activeProject.slug);
            nextCustomDbName = ctx.isCustomPgDbNamePermitted(
              detectedRepo.devConfigDbName,
              otherClaimed
            )
              ? detectedRepo.devConfigDbName
              : null;
          } else if (
            detectedRepo.devConfigUsesEnv &&
            nextCustomDbName &&
            isAllowedPostgresDbName(detectedRepo.devConfigDbName) &&
            nextCustomDbName === detectedRepo.devConfigDbName
          ) {
            const otherClaimed = await loadOtherClaimedDbs(ctx.state.activeProject.slug);
            nextCustomDbName = ctx.isCustomPgDbNamePermitted(nextCustomDbName, otherClaimed)
              ? nextCustomDbName
              : null;
          } else {
            nextCustomDbName = null;
          }
        } else if (nextCustomDbName && ctx.state.opfsMounted) {
          const otherClaimed = await loadOtherClaimedDbs(ctx.state.activeProject.slug);
          if (!ctx.isCustomPgDbNamePermitted(nextCustomDbName, otherClaimed)) {
            nextCustomDbName = null;
          }
        }
        const engineChanged = ctx.state.activeProject.dbEngine !== "postgres";
        const customDbChanged =
          (ctx.state.activeProject.customDbName || null) !== (nextCustomDbName || null);
        if (engineChanged) {
          appBuildCached = false;
        }
        if (engineChanged || customDbChanged || !ctx.state.activeProject.pgMajor) {
          const resolvedReconciledMajor =
            parsePgMajor(ctx.state.activeProject.pgMajor) ??
            parsePgMajor(ctx.state.activeProject.savedPgMajor) ??
            ((await detectLegacyPg17()) ? 17 : reqPgMajor ?? fallbackPgMajor);
          ctx.state.activeProject = {
            ...ctx.state.activeProject,
            dbEngine: "postgres",
            pgMajor: resolvedReconciledMajor,
            savedPgMajor: null,
            customDbName: nextCustomDbName,
            preferredClusterId: sanitizePreferredClusterId(ctx.state.activeProject.preferredClusterId),
          };
          if (engineChanged) {
            ctx.log(`Detected PostgreSQL Ecto Repo in workspace (${detectedRepo.repoModule || "Repo"})`);
          }
          await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false }).catch(() => {});
        }
      } else if (
        detectedRepo &&
        detectedRepo.adapter === "sqlite" &&
        ctx.state.activeProject.dbEngine === "postgres"
      ) {
        reconciledToSqlite = true;
        appBuildCached = false;
        ctx.state.activeProject = {
          ...ctx.state.activeProject,
          dbEngine: "sqlite",
          pgMajor: null,
          savedPgMajor: parsePgMajor(ctx.state.activeProject.pgMajor) ?? parsePgMajor(ctx.state.activeProject.savedPgMajor),
          customDbName: null,
          preferredClusterId: sanitizePreferredClusterId(ctx.state.activeProject.preferredClusterId),
        };
        ctx.log(`Detected SQLite Ecto Repo in workspace (${detectedRepo.repoModule || "Repo"})`);
        const reconciledSqlitePath = ctx.getSqlitePath(ctx.state.activeProject);
        if (ctx.state.activeProject.dbDeleted) {
          await ctx.runExec(
            `
            rm -f ${shQuote(reconciledSqlitePath)} ${shQuote(reconciledSqlitePath + "-wal")} ${shQuote(reconciledSqlitePath + "-shm")} ${shQuote(reconciledSqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
            "initOpfsWorkspaceReconcileSqliteDeleted"
          );
        } else {
          const linkRes = await ctx.runExec(
            buildSafeSqliteLinkScript(reconciledSqlitePath),
            "initOpfsWorkspaceReconcileSqliteLink"
          );
          if (linkRes.code !== 0) {
            throw new Error(linkRes.stderr || "Failed to link reconciled SQLite database");
          }
        }
        await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
      }

      if (
        ctx.state.activeProject.dbEngine === "sqlite" &&
        !ctx.state.activeProject.dbDeleted &&
        !stoppedPhoenixBeforeRestore &&
        !stoppedPhoenixForSqlite
      ) {
        if (repoPaused) {
          const resumeRes = await ctx.resumeDemoRepo(ctx.getSqlitePath(ctx.state.activeProject));
          ctx.assertNotDisposed("initOpfsWorkspace");
          dbRebound = Boolean(resumeRes.ok);
        } else {
          dbRebound = false;
        }
      }

      if (!callerManagesRollback && ctx.state.opfsMounted && !claimedLookupFailed) {
        await ctx.persistActiveProjectMeta(ctx.state.activeProject);
      }
    } catch (err) {
      if (!callerManagesRollback && !ctx.isControllerDisposed()) {
        if (stoppedPhoenixForSqlite || stoppedPhoenixBeforeRestore) {
          await ctx.stopPhoenixProcess().catch(() => {});
          let recoveredSup = false;
          try {
            await ctx.startPhoenixSupervisor({ needCompile: wipedDemoBuild });
            recoveredSup = true;
          } catch {
            await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "initOpfsWorkspaceCleanup").catch(() => {});
          }
          if (
            recoveredSup &&
            ctx.state.activeProject.dbEngine === "sqlite" &&
            ctx.state.activeProject.dbDeleted &&
            !ctx.isControllerDisposed()
          ) {
            await ctx.enforceDeletedSqliteAfterBoot(
              ctx.state.activeProject,
              25000,
              "initOpfsWorkspaceRecoveryDeletedDbCleanup"
            );
          }
          ctx.emitServerState(
            recoveredSup ? "ready" : "error",
            recoveredSup ? "Running" : err?.message || "Workspace initialization failed"
          );
        } else if (
          repoPaused &&
          !dbRebound &&
          ctx.state.activeProject.dbEngine === "sqlite" &&
          !ctx.state.activeProject.dbDeleted
        ) {
          await ctx.resumeDemoRepo(ctx.getSqlitePath(ctx.state.activeProject)).catch(() => {});
        }
      }
      throw err;
    }

    const canHotRebindPg =
      !isNonPhoenixRepo &&
      bootedEngine === "postgres" &&
      ctx.state.activeProject.dbEngine === "postgres" &&
      !stoppedPhoenixBeforeRestore &&
      !mixExsChanged &&
      !mixFilesChanged &&
      !configChanged &&
      !supervisionChanged &&
      !reconciledToSqlite;

    const activeBinding =
      !callerManagesRollback && !targetProjectOverride ? getActiveBootPgDeferral() : null;
    const pgFsm = options?.clusterPgFsm || ctx.state?.clusterPgFsm || activeBinding?.fsm || null;
    const fsmBootGen = pgFsm ? pgFsm.getState().bootGen : activeBinding?.bootGen;
    const hasExistingDbEngine = Boolean(ctx.state.opfsMounted && sourceMeta?.dbEngine);
    const hasExplicitPending =
      typeof options?.clusterPgEnrollmentPending === "boolean" ||
      typeof options?.isClusterPgEnrollmentPending === "function";
    const enrollmentPending =
      typeof options?.clusterPgEnrollmentPending === "boolean"
        ? options.clusterPgEnrollmentPending
        : typeof options?.isClusterPgEnrollmentPending === "function"
          ? Boolean(options.isClusterPgEnrollmentPending())
          : pgFsm
            ? Boolean(pgFsm.getState().enrollmentPending)
            : Boolean(ctx.state?.clusterPgEnrollmentPending);
    const usePgPreboot =
      typeof options?.usePgPreboot === "boolean"
        ? options.usePgPreboot
        : typeof options?.bootPlan?.usePgPreboot === "boolean"
          ? options.bootPlan.usePgPreboot
          : typeof ctx.bootPlan?.usePgPreboot === "boolean"
            ? ctx.bootPlan.usePgPreboot
            : typeof ctx.state?.usePgPreboot === "boolean"
              ? ctx.state.usePgPreboot
              : typeof activeBinding?.usePgPreboot === "boolean"
                ? activeBinding.usePgPreboot
                : bootedEngine === "postgres";

    let deferredByFsm = false;
    if (!callerManagesRollback && !targetProjectOverride) {
      if (pgFsm && !hasExplicitPending) {
        const decided = pgFsm.dispatch({
          type: "opfs_seed_decide",
          bootGen: fsmBootGen,
          usePgPreboot,
          canHotRebindPg,
          hasExistingDbEngine,
        });
        deferredByFsm = decided.state.phase === "deferred_waiting";
      } else {
        deferredByFsm = canDeferClusterPg({
          enrollmentPending,
          usePgPreboot,
          canHotRebindPg,
          hasExistingDbEngine,
        });
      }
    }

    if (deferredByFsm) {
      ctx.state.localPgDaemonStarted = false;
      ctx.state.deferredClusterPgActive = true;
      const dbInfo = await ctx.inspectDatabaseInternal().catch(() => null);
      ctx.state.workspaceInitOk = true;
      ctx.log(
        `Deferring local ${activePgLabel()} startup for pending cluster enrollment (project=${ctx.state.activeProject.slug}, opfs=${ctx.state.opfsMounted})`
      );
      return {
        deferredClusterPg: true, localPgDaemonStarted: false, restoredExisting,
        opfsMounted: ctx.state.opfsMounted, detectedPostgresRepo, isNonPhoenixRepo,
        needsRecompile: false, needsRestart: false, appBuildCached, bootedEngine,
        mixExsChanged, mixFilesChanged, configChanged, codeChanged, supervisionChanged,
        stoppedPhoenixBeforeRestore, dbRebound: false,
        project: { ...ctx.state.activeProject }, db: dbInfo,
      };
    }

    ctx.state.deferredClusterPgActive = false;
    ctx.state.localPgDaemonStarted = false;

    if (
      !isNonPhoenixRepo &&
      (restoredExisting || detectedPostgresRepo || !ctx.state.opfsMounted) &&
      ctx.state.activeProject.dbEngine === "postgres"
    ) {
      const pgLbl = activePgLabel();
      if (!callerManagesRollback) {
        ctx.emitServerState("starting", `Starting ${pgLbl}`, canHotRebindPg
          ? { title: `Restoring ${pgLbl} workspace`, steps: [`Start ${pgLbl}`, `Connect ${pgLbl}`], activeIndex: 0 }
          : { title: `Restoring ${pgLbl} workspace`, steps: ["Stop snapshot server", `Start ${pgLbl}`, "Start Phoenix server"], activeIndex: 1 }
        );
      }
      try {
        const startRes = await ctx.startPostgresInternal({
          dbName: ctx.getDbName(ctx.state.activeProject),
          ensureDb: !ctx.state.activeProject.dbDeleted,
          skipInspect: true,
          pgMajor: ctx.state.activeProject.pgMajor,
        });
        if (parsePgMajor(startRes?.pgMajor) !== null && ctx.state.activeProject.pgMajor !== startRes.pgMajor) {
          ctx.state.activeProject = { ...ctx.state.activeProject, pgMajor: startRes.pgMajor };
        }
        ctx.state.localPgDaemonStarted = true;
        if (!callerManagesRollback && !targetProjectOverride && pgFsm && !hasExplicitPending) {
          pgFsm.dispatch({ type: "opfs_local_pg_started", bootGen: fsmBootGen });
        }
        const livePgLbl = activePgLabel();
        if (canHotRebindPg) {
          if (ctx.state.activeProject.dbDeleted) {
            dbRebound = true;
            if (!callerManagesRollback) ctx.emitServerState("ready", `${livePgLbl} ready`);
          } else {
            if (!callerManagesRollback) {
              ctx.emitServerState("starting", `Connecting ${livePgLbl}`, {
                title: `Restoring ${livePgLbl} workspace`,
                steps: [`Start ${livePgLbl}`, `Connect ${livePgLbl}`],
                activeIndex: 1,
              });
            }
            const pgResume = await ctx
              .resumeDemoRepoPg(ctx.getDbName(ctx.state.activeProject))
              .catch(() => ({ ok: false }));
            ctx.assertNotDisposed("initOpfsWorkspace");
            dbRebound = Boolean(pgResume?.ok);
            if (dbRebound && !callerManagesRollback) ctx.emitServerState("ready", `${livePgLbl} ready`);
          }
        }
      } catch (err) {
        ctx.state.localPgDaemonStarted = false;
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        ctx.log(`PostgreSQL auto-start warning (${err.message})`);
      }
    }

    const pgPrebootHotReady = canHotRebindPg && dbRebound;
    const needsRecompile = isNonPhoenixRepo
      ? false
      : pgPrebootHotReady || appBuildCached
        ? false
        : mixExsChanged ||
          mixFilesChanged ||
          ctx.state.activeProject.dbEngine !== bootedEngine ||
          reconciledToSqlite ||
          supervisionChanged ||
          stoppedPhoenixBeforeRestore;
    const needsRestart = isNonPhoenixRepo
      ? false
      : pgPrebootHotReady
        ? false
        : needsRecompile ||
          ctx.state.activeProject.dbEngine !== bootedEngine ||
          reconciledToSqlite ||
          mixFilesChanged ||
          configChanged ||
          stoppedPhoenixForSqlite ||
          stoppedPhoenixBeforeRestore ||
          supervisionChanged ||
          (ctx.state.activeProject.dbEngine === "sqlite" && !ctx.state.activeProject.dbDeleted && !dbRebound) ||
          (ctx.state.activeProject.dbEngine === "postgres" && !ctx.state.activeProject.dbDeleted && !dbRebound);

    if (isNonPhoenixRepo && !callerManagesRollback) {
      ctx.emitServerState("ready", "Non-Phoenix repository restored");
    }

    const dbInfo = await ctx.inspectDatabaseInternal().catch(() => null);
    ctx.state.workspaceInitOk = true;
    ctx.log(
      `Workspace ready project=${ctx.state.activeProject.slug} booted=${bootedEngine} opfs=${ctx.state.opfsMounted} restored=${restoredExisting} mixChanged=${mixExsChanged} mixFilesChanged=${mixFilesChanged} configChanged=${configChanged} codeChanged=${codeChanged} supervisionChanged=${supervisionChanged} appBuildCached=${appBuildCached} dbRebound=${dbRebound} isNonPhoenixRepo=${isNonPhoenixRepo} needsRestart=${needsRestart}`
    );

    return {
      deferredClusterPg: false, localPgDaemonStarted: Boolean(ctx.state.localPgDaemonStarted),
      restoredExisting, opfsMounted: ctx.state.opfsMounted, detectedPostgresRepo, isNonPhoenixRepo,
      needsRecompile, needsRestart, appBuildCached, bootedEngine,
      mixExsChanged, mixFilesChanged, configChanged, codeChanged, supervisionChanged,
      stoppedPhoenixBeforeRestore, dbRebound,
      project: { ...ctx.state.activeProject }, db: dbInfo,
    };
  }

  return { _initOpfsWorkspaceInternal };
}
