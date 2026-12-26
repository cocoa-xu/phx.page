// Shared cluster PostgreSQL loopback tunnel bridge, per-slot deployment
// env wiring, and transactional attach/detach with local workspace restore.

import { SUPPORTED_PG_MAJORS } from "../../cluster/core/db_charter.js";
import {
  POSTGREX_DEP_REQ,
  patchDevExsRepoConfig,
  patchRepoExAdapter,
  patchTestExsRepoConfig,
} from "../elixir/config_patcher.js";
import { ensureMixDep } from "../elixir/mix_exs_parser.js";
import { buildSafeClearAppBuildSh, writeWorkspaceTextFileAtomic } from "./posix_sync_sh.js";
import {
  PHX_RESTART_FLAG,
  WORKSPACE_APP_DIR,
  normalizeClusterSlot,
  sanitizeClusterAppEnv,
  sanitizePreferredClusterId,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

function resolveBridgePgMajor(val) {
  return Number.isInteger(val) && SUPPORTED_PG_MAJORS.includes(val) ? val : null;
}

export function createClusterPgBridge(ctx) {
  async function _setClusterSlotInternal(
    rawSlot,
    { restartIfChanged = false, onOutput = null } = {}
  ) {
    ctx.assertNotDisposed("setClusterSlot");
    const nextSlot = normalizeClusterSlot(rawSlot);
    if (nextSlot === ctx.state.clusterEffectiveSlot) {
      return { ok: true, changed: false, slot: ctx.state.clusterEffectiveSlot };
    }
    ctx.state.clusterEffectiveSlot = nextSlot;
    await ctx.writePhxEnvFile(ctx.state.activeProject, {
      includePostgres: ctx.state.manualPostgresMode,
    });
    let restart = null;
    if (restartIfChanged) {
      restart = await ctx.restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        onOutput,
      });
    }
    return { ok: true, changed: true, slot: ctx.state.clusterEffectiveSlot, restart };
  }

  async function _setClusterCustomEnvInternal(
    rawEnv,
    { slot = undefined, restartIfChanged = false, onOutput = null } = {}
  ) {
    ctx.assertNotDisposed("setClusterCustomEnv");
    const nextEnv = sanitizeClusterAppEnv(rawEnv);
    const nextSlot =
      slot !== undefined ? normalizeClusterSlot(slot) : ctx.state.clusterEffectiveSlot;
    const prevFp = JSON.stringify(ctx.state.clusterCustomEnv);
    const nextFp = JSON.stringify(nextEnv);
    if (prevFp === nextFp && nextSlot === ctx.state.clusterEffectiveSlot) {
      return {
        ok: true,
        changed: false,
        env: { ...ctx.state.clusterCustomEnv },
        slot: ctx.state.clusterEffectiveSlot,
      };
    }
    const envChanged = prevFp !== nextFp;
    ctx.state.clusterCustomEnv = nextEnv;
    ctx.state.clusterEffectiveSlot = nextSlot;
    await ctx.writePhxEnvFile(ctx.state.activeProject, {
      includePostgres: ctx.state.manualPostgresMode,
    });
    let restart = null;
    if (restartIfChanged && envChanged) {
      restart = await ctx.restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        onOutput,
      });
    } else if (!envChanged && typeof ctx.setClusterSlotInBeam === "function") {
      await ctx.setClusterSlotInBeam(nextSlot).catch(() => {});
    }
    return {
      ok: true,
      changed: true,
      env: { ...ctx.state.clusterCustomEnv },
      slot: ctx.state.clusterEffectiveSlot,
      restart,
    };
  }

  async function _attachRemoteClusterPostgresInternal(
    pgInfo,
    {
      onOutput = null,
      onStep = null,
      rollbackTimeoutMs = 25000,
      deferredClusterPgActive = undefined,
      localPgDaemonStarted = undefined,
    } = {}
  ) {
    ctx.assertNotDisposed("attachRemoteClusterPostgres");
    const pgFsm = ctx.state.clusterPgFsm || null;
    const pgFsmGen = pgFsm ? pgFsm.getState().bootGen : undefined;
    if (typeof deferredClusterPgActive === "boolean") {
      ctx.state.deferredClusterPgActive = deferredClusterPgActive;
    }
    if (typeof localPgDaemonStarted === "boolean") {
      ctx.state.localPgDaemonStarted = localPgDaemonStarted;
    }
    if (!pgInfo || typeof pgInfo !== "object") {
      throw new Error("Remote cluster PostgreSQL info is required");
    }
    const host = pgInfo.host === "127.0.0.1" ? "127.0.0.1" : "";
    const port = Number(pgInfo.port);
    if (!host || !Number.isInteger(port) || port !== 15432) {
      throw new Error("Remote cluster PostgreSQL must target loopback tunnel 127.0.0.1:15432");
    }
    const targetPgDbName = validatePostgresDbName(pgInfo.dbName);
    const nextCustomEnv =
      pgInfo.env !== undefined ? sanitizeClusterAppEnv(pgInfo.env) : ctx.state.clusterCustomEnv;
    const nextSlot =
      pgInfo.slot !== undefined ? normalizeClusterSlot(pgInfo.slot) : ctx.state.clusterEffectiveSlot;

    const emitStep = (msg) => {
      if (typeof onStep === "function" && !ctx.isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };

    const targetPgMajor =
      resolveBridgePgMajor(pgInfo.pgMajor) ?? resolveBridgePgMajor(ctx.state.activeProject?.pgMajor);
    const pgLabel = targetPgMajor ? `PostgreSQL ${targetPgMajor}` : "PostgreSQL";
    const pgShort = targetPgMajor ? `PG ${targetPgMajor}` : "PG";

    const nextRemote = {
      host,
      port,
      dbName: targetPgDbName,
      ...(targetPgMajor ? { pgMajor: targetPgMajor } : {}),
      providerNodeId: String(pgInfo.providerNodeId || ""),
      providerRole: String(pgInfo.providerRole || "control"),
    };

    if (
      ctx.state.remoteClusterPg &&
      ctx.state.remoteClusterPg.host === nextRemote.host &&
      ctx.state.remoteClusterPg.port === nextRemote.port &&
      ctx.state.remoteClusterPg.dbName === nextRemote.dbName &&
      (ctx.state.remoteClusterPg.pgMajor || null) === (nextRemote.pgMajor || null) &&
      ctx.state.remoteClusterPg.providerNodeId === nextRemote.providerNodeId &&
      JSON.stringify(ctx.state.clusterCustomEnv) === JSON.stringify(nextCustomEnv) &&
      ctx.state.clusterEffectiveSlot === nextSlot &&
      ctx.state.activeProject.dbEngine === "postgres"
    ) {
      ctx.state.deferredClusterPgActive = false;
      pgFsm?.dispatch?.({ type: "pg_attach_ok", bootGen: pgFsmGen });
      const db = await ctx.inspectDatabaseInternal();
      return { ok: true, switched: false, alreadyActive: true, changedFiles: [], db };
    }

    emitStep(`Inspecting project for cluster ${pgLabel}`);
    pgFsm?.dispatch?.({ type: "pg_attach_start", bootGen: pgFsmGen });
    const repoInfo = await ctx.inspectProjectRepoInternal();

    if (repoInfo.adapter === "postgres") {
      const prevRemote = ctx.state.remoteClusterPg;
      const prevEnv = ctx.state.clusterCustomEnv;
      const prevSlot = ctx.state.clusterEffectiveSlot;
      const prevProject = { ...ctx.state.activeProject };
      ctx.state.remoteClusterPg = nextRemote;
      ctx.state.clusterCustomEnv = nextCustomEnv;
      ctx.state.clusterEffectiveSlot = nextSlot;
      ctx.state.activeProject = {
        ...ctx.state.activeProject,
        dbEngine: "postgres",
        dbDeleted: false,
        preferredClusterId: sanitizePreferredClusterId(ctx.state.activeProject.preferredClusterId),
      };
      try {
        emitStep(`Updating DATABASE_URL to cluster ${pgLabel}`);
        await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
        const customEnvChanged = JSON.stringify(prevEnv) !== JSON.stringify(nextCustomEnv);
        let hotRebound = false;
        if (!customEnvChanged && typeof ctx.resumeDemoRepoPg === "function") {
          emitStep(`Hot-rebinding Ecto Repo to cluster ${pgLabel}`);
          const hotRes = await ctx
            .resumeDemoRepoPg(targetPgDbName, {
              host: nextRemote.host,
              port: nextRemote.port,
              runMigrations: pgInfo.mode === "external",
              slot: nextSlot,
            })
            .catch(() => ({ ok: false }));
          hotRebound = Boolean(hotRes?.ok);
        }
        let restartRes = null;
        if (!hotRebound) {
          emitStep(`Restarting Phoenix on shared ${pgLabel}`);
          restartRes = await ctx.restartPhoenixInternal({
            fetchDeps: false,
            needCompile: false,
            callerManagesRollback: true,
            onOutput,
          });
          if (!restartRes?.ok) {
            throw new Error(
              restartRes?.error || `Failed restarting Phoenix for cluster ${pgLabel}`
            );
          }
        }
        const fsmLocalRunning = pgFsm ? pgFsm.getState().localPgRunning : undefined;
        const effectiveLocalRunning =
          typeof ctx.state.localPgDaemonStarted === "boolean"
            ? ctx.state.localPgDaemonStarted
            : fsmLocalRunning;
        const shouldStopLocalPg =
          !ctx.state.manualPostgresMode &&
          (effectiveLocalRunning === true ||
            (effectiveLocalRunning === undefined && !ctx.state.deferredClusterPgActive));
        if (shouldStopLocalPg) {
          await ctx.stopPostgresInternal().catch(() => {});
          ctx.state.localPgDaemonStarted = false;
          pgFsm?.dispatch?.({ type: "local_pg_stopped", bootGen: pgFsmGen });
        }
        const wasDeferredAttach = Boolean(ctx.state.deferredClusterPgActive);
        ctx.state.deferredClusterPgActive = false;
        pgFsm?.dispatch?.({ type: "pg_attach_ok", bootGen: pgFsmGen });
        const db = await ctx.inspectDatabaseInternal();
        return {
          ok: true,
          switched: true,
          fastPath: true,
          hotRebound,
          wasDeferredAttach,
          changedFiles: [],
          db,
          restart: restartRes,
        };
      } catch (err) {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        pgFsm?.dispatch?.({ type: "pg_attach_failed", bootGen: pgFsmGen });
        ctx.state.remoteClusterPg = prevRemote;
        ctx.state.clusterCustomEnv = prevEnv;
        ctx.state.clusterEffectiveSlot = prevSlot;
        ctx.state.activeProject = prevProject;
        await ctx
          .writePhxEnvFile(prevProject, { includePostgres: ctx.state.manualPostgresMode })
          .catch(() => {});
        const skipDeferredRollbackRestart = Boolean(
          ctx.state.deferredClusterPgActive && !ctx.state.localPgDaemonStarted
        );
        if (!skipDeferredRollbackRestart) {
          await ctx.restartPhoenixInternal({ fetchDeps: false, needCompile: false }).catch(() => {});
        }
        await ctx.inspectDatabaseInternal().catch(() => {});
        throw err;
      }
    }

    if (!repoInfo.canAutoSwitch) {
      throw new Error(repoInfo.reason || `Project cannot auto-switch to cluster ${pgLabel}`);
    }

    const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "postgres");
    const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
      otpApp: repoInfo.otpApp,
      repoModule: repoInfo.repoModule,
      targetEngine: "postgres",
      dbName: targetPgDbName,
    });
    const testPatch = repoInfo.hasTestExs
      ? patchTestExsRepoConfig(repoInfo.testExsContent, {
          otpApp: repoInfo.otpApp,
          repoModule: repoInfo.repoModule,
          targetEngine: "postgres",
          dbName: targetPgDbName,
        })
      : { ok: true, content: "", changed: false };
    const mixPatch = ensureMixDep(repoInfo.mixExsContent, "postgrex", POSTGREX_DEP_REQ);

    if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
      throw new Error(
        (!repoPatch.ok && repoPatch.reason) ||
          (!devPatch.ok && devPatch.reason) ||
          (!testPatch.ok && testPatch.reason) ||
          (!mixPatch.ok && mixPatch.reason) ||
          "Automatic PostgreSQL configuration patching is unavailable"
      );
    }

    const patchPlan = [];
    if (repoPatch.changed) {
      patchPlan.push({
        relPath: repoInfo.repoFile,
        original: repoInfo.repoExContent,
        next: repoPatch.content,
      });
    }
    if (devPatch.changed) {
      patchPlan.push({
        relPath: "config/dev.exs",
        original: repoInfo.devExsContent,
        next: devPatch.content,
      });
    }
    if (repoInfo.hasTestExs && testPatch.changed) {
      patchPlan.push({
        relPath: "config/test.exs",
        original: repoInfo.testExsContent,
        next: testPatch.content,
      });
    }
    if (mixPatch.changed) {
      patchPlan.push({
        relPath: "mix.exs",
        original: repoInfo.mixExsContent,
        next: mixPatch.content,
      });
    }

    const prevRemote = ctx.state.remoteClusterPg;
    const prevEnv = ctx.state.clusterCustomEnv;
    const prevSlot = ctx.state.clusterEffectiveSlot;
    const prevProject = { ...ctx.state.activeProject };
    const prevManual = ctx.state.manualPostgresMode;
    const savedBackup = ctx.state.preRemotePgBackup || {
      files: patchPlan.map((p) => ({ relPath: p.relPath, original: p.original })),
      prevProject,
      otpApp: repoInfo.otpApp || "demo",
    };

    const pgSteps = [
      "Stop Phoenix server",
      `Configure Ecto for cluster ${pgShort}`,
      `Compile for ${pgLabel}`,
      `Start Phoenix on shared ${pgShort}`,
    ];
    let stoppedPhoenix = false;
    let restarted = false;

    try {
      ctx.emitServerState("restarting", `Connecting to cluster ${pgLabel}`, {
        title: `Connecting to Cluster ${pgLabel}`,
        steps: pgSteps,
        activeIndex: 0,
      });
      emitStep("Stopping Phoenix server");
      stoppedPhoenix = true;
      await ctx.stopPhoenixProcess();
      await ctx
        .runExec(buildSafeClearAppBuildSh(repoInfo.otpApp), "attachRemotePgClearBuild")
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });

      ctx.emitServerState("restarting", `Configuring Ecto for cluster ${pgLabel}`, {
        title: `Connecting to Cluster ${pgLabel}`,
        steps: pgSteps,
        activeIndex: 1,
      });
      emitStep("Updating repo.ex and dev.exs");
      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(ctx.runExec, item.relPath, item.next, "attachRemotePgPatch");
      }

      ctx.state.manualPostgresMode = false;
      ctx.state.remoteClusterPg = nextRemote;
      ctx.state.clusterCustomEnv = nextCustomEnv;
      ctx.state.clusterEffectiveSlot = nextSlot;
      ctx.state.activeProject = {
        ...ctx.state.activeProject,
        dbEngine: "postgres",
        dbDeleted: false,
        preferredClusterId: sanitizePreferredClusterId(ctx.state.activeProject.preferredClusterId),
      };
      await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });

      ctx.emitServerState("compiling", `Compiling for shared ${pgLabel}`, {
        title: `Connecting to Cluster ${pgLabel}`,
        steps: pgSteps,
        activeIndex: 2,
      });
      emitStep(`Compiling for shared ${pgLabel}`);
      const depsGetLines = [
        "if [ ! -d deps/postgrex ]; then",
        "  mix deps.get",
        "fi",
      ];
      const mixScript = [
        "set -e",
        ctx.buildMixEnvHeader(ctx.state.activeProject, { includePostgres: false }),
        ...depsGetLines,
        "mix do compile, ecto.migrate",
      ].join("\n");
      const migRes = await ctx.runStreamingShell(mixScript, { cwd: WORKSPACE_APP_DIR, onOutput });
      if (migRes.code !== 0) {
        throw new Error(
          migRes.stderr?.trim() ||
            migRes.stdout?.trim() ||
            `Failed compiling or migrating against shared cluster ${pgLabel}`
        );
      }

      ctx.emitServerState("starting", `Starting Phoenix on shared ${pgLabel}`, {
        title: `Connecting to Cluster ${pgLabel}`,
        steps: pgSteps,
        activeIndex: 3,
      });
      emitStep(`Starting Phoenix on shared ${pgLabel}`);
      const restartRes = await ctx.restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        skipStop: true,
        callerManagesRollback: true,
        onOutput,
      });
      if (!restartRes?.ok) {
        throw new Error(restartRes?.error || `Failed restarting Phoenix on shared ${pgLabel}`);
      }

      restarted = true;
      ctx.state.preRemotePgBackup = savedBackup;
      pgFsm?.dispatch?.({ type: "pg_attach_ok", bootGen: pgFsmGen });
      const changedFiles = patchPlan.map((p) => ({ path: p.relPath, content: p.next }));
      const db = await ctx.inspectDatabaseInternal();
      return {
        ok: true,
        switched: true,
        changedFiles,
        db,
        restart: restartRes,
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      pgFsm?.dispatch?.({ type: "pg_attach_failed", bootGen: pgFsmGen });
      ctx.log(`Rolling back failed remote cluster PG attach (${err?.message || err})...`);
      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(
          ctx.runExec,
          item.relPath,
          item.original,
          "attachRemotePgRollback"
        ).catch(() => {});
      }
      await ctx
        .runExec(
          buildSafeClearAppBuildSh(repoInfo.otpApp, { touchSources: true }),
          "attachRemotePgRollbackBuild"
        )
        .catch(() => {});
      ctx.state.remoteClusterPg = prevRemote;
      ctx.state.clusterCustomEnv = prevEnv;
      ctx.state.clusterEffectiveSlot = prevSlot;
      ctx.state.activeProject = prevProject;
      ctx.state.manualPostgresMode = prevManual;
      await ctx.writePhxEnvFile(prevProject, { includePostgres: prevManual }).catch(() => {});
      if (stoppedPhoenix) {
        await ctx.stopPhoenixProcess().catch(() => {});
        try {
          await ctx.startPhoenixSupervisor({ needCompile: true });
          restarted = true;
          await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => {});
        } catch {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "attachRemotePgCleanup").catch(() => {});
        }
      }
      await ctx.inspectDatabaseInternal().catch(() => {});
      throw err;
    } finally {
      if (!ctx.isControllerDisposed() && !restarted && stoppedPhoenix) {
        await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "attachRemotePgCleanup").catch(() => {});
      }
    }
  }

  async function _detachRemoteClusterPostgresInternal({
    revertToLocal = false,
    clearCustomEnv = false,
    clearSlot = false,
    onOutput = null,
    onStep = null,
  } = {}) {
    ctx.assertNotDisposed("detachRemoteClusterPostgres");
    const wasRemote = Boolean(ctx.state.remoteClusterPg);
    const backup = ctx.state.preRemotePgBackup;
    ctx.state.remoteClusterPg = null;
    if (clearCustomEnv === true) {
      ctx.state.clusterCustomEnv = {};
    }
    if (clearSlot === true) {
      ctx.state.clusterEffectiveSlot = "";
    }
    ctx.state.preRemotePgBackup = null;

    if (!wasRemote) {
      return { ok: true, detached: false, changedFiles: [] };
    }

    if (revertToLocal && backup && Array.isArray(backup.files) && backup.files.length > 0) {
      if (typeof onStep === "function") {
        try {
          onStep("Restoring local database configuration");
        } catch {}
      }
      await ctx.stopPhoenixProcess().catch(() => {});
      for (const f of backup.files) {
        await writeWorkspaceTextFileAtomic(
          ctx.runExec,
          f.relPath,
          f.original,
          "detachRemotePgRestore"
        ).catch(() => {});
      }
      await ctx
        .runExec(
          buildSafeClearAppBuildSh(backup.otpApp || "demo", { touchSources: true }),
          "detachRemotePgClearBuild"
        )
        .catch(() => {});
      ctx.state.activeProject = {
        ...backup.prevProject,
        preferredClusterId: sanitizePreferredClusterId(backup.prevProject?.preferredClusterId),
      };
      await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false }).catch(() => {});
      const restartRes = await ctx.restartPhoenixInternal({
        fetchDeps: false,
        needCompile: true,
        skipStop: true,
        onOutput,
      });
      const db = await ctx.inspectDatabaseInternal().catch(() => null);
      return {
        ok: Boolean(restartRes?.ok),
        detached: true,
        changedFiles: backup.files.map((f) => ({ path: f.relPath, content: f.original })),
        db,
        restart: restartRes,
      };
    }

    await ctx
      .writePhxEnvFile(ctx.state.activeProject, { includePostgres: ctx.state.manualPostgresMode })
      .catch(() => {});
    let restartRes = null;
    let hotRebound = false;
    if (revertToLocal) {
      const targetDbName = ctx.getDbName(ctx.state.activeProject);
      if (
        ctx.state.activeProject.dbEngine === "postgres" &&
        ctx.state.localPgDaemonStarted === false &&
        typeof ctx.startPostgresInternal === "function"
      ) {
        await ctx
          .startPostgresInternal({
            dbName: targetDbName,
            ensureDb: !ctx.state.activeProject.dbDeleted,
          })
          .then(() => {
            ctx.state.localPgDaemonStarted = true;
          })
          .catch(() => {});
      }
      if (
        ctx.state.activeProject.dbEngine === "postgres" &&
        !clearCustomEnv &&
        typeof ctx.resumeDemoRepoPg === "function"
      ) {
        if (typeof onStep === "function") {
          const localMajor = resolveBridgePgMajor(ctx.state.activeProject?.pgMajor);
          try {
            onStep(`Hot-rebinding Ecto Repo to local ${localMajor ? `PostgreSQL ${localMajor}` : "PostgreSQL"}`);
          } catch {}
        }
        const hotRes = await ctx
          .resumeDemoRepoPg(targetDbName, {
            host: "127.0.0.1",
            port: 5432,
            runMigrations: !ctx.state.activeProject.dbDeleted,
            slot: ctx.state.clusterEffectiveSlot,
          })
          .catch(() => ({ ok: false }));
        hotRebound = Boolean(hotRes?.ok);
      }
      if (!hotRebound) {
        if (ctx.state.activeProject.dbEngine === "postgres" && !ctx.state.activeProject.dbDeleted) {
          await ctx
            .runExec(
              `cd ${shQuote(WORKSPACE_APP_DIR)} && [ -f /tmp/phx_env.sh ] && . /tmp/phx_env.sh; mix ecto.migrate --no-compile >/dev/null 2>&1 || true`,
              "detachRemotePgMigrate"
            )
            .catch(() => {});
        }
        if (typeof onStep === "function") {
          try {
            onStep("Restarting Phoenix on local database");
          } catch {}
        }
        restartRes = await ctx.restartPhoenixInternal({
          fetchDeps: false,
          needCompile: false,
          onOutput,
        });
      }
    }
    const db = await ctx.inspectDatabaseInternal().catch(() => null);
    ctx.state.clusterPgFsm?.dispatch?.({
      type: "pg_detached",
      bootGen: ctx.state.clusterPgFsm.getState().bootGen,
      localPgRunning: Boolean(ctx.state.localPgDaemonStarted),
    });
    return {
      ok: hotRebound ? true : restartRes ? Boolean(restartRes.ok) : true,
      detached: true,
      hotRebound,
      changedFiles: [],
      db,
      ...(restartRes ? { restart: restartRes } : {}),
    };
  }

  return {
    _setClusterSlotInternal,
    _setClusterCustomEnvInternal,
    _attachRemoteClusterPostgresInternal,
    _detachRemoteClusterPostgresInternal,
  };
}
