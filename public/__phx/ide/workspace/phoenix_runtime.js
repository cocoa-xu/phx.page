// Phoenix server lifecycle management: stop, start supervisor, readiness
// polling (preferring fetchInVm), mix deps.get / compile / migrate restart
// orchestration, and deleted SQLite post-boot cleanup.

import {
  BEAM_ERL_OPTS,
  DEFAULT_PATH,
  DEV_ERL_COMPILER_OPTIONS,
  OTP_APP_RE,
  PHX_ENV_FILE,
  PHX_NEED_COMPILE_FLAG,
  PHX_PID_FILE,
  PHX_RESTART_FLAG,
  PHX_SERVER_LOOP_BIN,
  PHX_SUPERVISOR_PID_FILE,
  WORKSPACE_APP_DIR,
  detectNifCompilerError,
  shQuote,
} from "./validators.js";
import { createTidewaveMcp, parseMcpEvalResultLite } from "./tidewave_mcp.js";

export { createTidewaveMcp, parseMcpEvalResultLite };

export function createPhoenixRuntime(ctx) {
  const mcp = createTidewaveMcp(ctx);

  async function stopPhoenixProcess() {
    ctx.assertNotDisposed("stopPhoenixProcess");
    ctx.emitServerState("restarting", "Stopping Phoenix server");
    mcp.resetMcpSession();
    await ctx.runExec(
      `
      touch ${shQuote(PHX_RESTART_FLAG)}
      if [ -f ${shQuote(PHX_SUPERVISOR_PID_FILE)} ]; then
        SUP_PID="$(cat ${shQuote(PHX_SUPERVISOR_PID_FILE)} 2>/dev/null || true)"
        [ -n "$SUP_PID" ] && kill -TERM "$SUP_PID" 2>/dev/null || true
      fi
      if [ -f ${shQuote(PHX_PID_FILE)} ]; then
        PHX_PID="$(cat ${shQuote(PHX_PID_FILE)} 2>/dev/null || true)"
        [ -n "$PHX_PID" ] && kill -TERM "$PHX_PID" 2>/dev/null || true
      fi
      pkill -TERM -f "[p]hx-server-loop" 2>/dev/null || true
      pkill -TERM -f "[w]hile true.*phx\\.server" 2>/dev/null || true
      pkill -TERM -f "[p]hx\\.server" 2>/dev/null || true
      i=0
      while [ "$i" -lt 60 ]; do
        if ! pgrep -f "[p]hx-server-loop" >/dev/null 2>&1 && ! pgrep -f "[w]hile true.*phx\\.server" >/dev/null 2>&1 && ! pgrep -f "[p]hx\\.server" >/dev/null 2>&1; then
          break
        fi
        sleep 0.05
        i=$((i + 1))
      done
      if pgrep -f "[p]hx-server-loop" >/dev/null 2>&1 || pgrep -f "[w]hile true.*phx\\.server" >/dev/null 2>&1 || pgrep -f "[p]hx\\.server" >/dev/null 2>&1; then
        pkill -KILL -f "[p]hx-server-loop" 2>/dev/null || true
        pkill -KILL -f "[w]hile true.*phx\\.server" 2>/dev/null || true
        pkill -KILL -f "[p]hx\\.server" 2>/dev/null || true
        sleep 0.2
      fi
      rm -f ${shQuote(PHX_PID_FILE)} ${shQuote(PHX_SUPERVISOR_PID_FILE)}
    `,
      "stopPhoenixProcess"
    );
  }

  async function startPhoenixSupervisor({ needCompile = false } = {}) {
    ctx.assertNotDisposed("startPhoenixSupervisor");
    await ctx.writePhxEnvFile(ctx.state.activeProject);
    const compileFlagCmd = needCompile
      ? `touch ${shQuote(PHX_NEED_COMPILE_FLAG)}`
      : `rm -f ${shQuote(PHX_NEED_COMPILE_FLAG)}`;
    const launchScript = `
      set -e
      ${compileFlagCmd}
      rm -f ${shQuote(PHX_RESTART_FLAG)}
      if [ -x ${shQuote(PHX_SERVER_LOOP_BIN)} ]; then
        setsid ${shQuote(PHX_SERVER_LOOP_BIN)} </dev/null >/tmp/phoenix.log 2>&1 &
      else
        export PATH=${shQuote(DEFAULT_PATH)}
        export LD_LIBRARY_PATH="/opt/phx/lib"
        export ELIXIR_ERL_OPTIONS=${shQuote(BEAM_ERL_OPTS)}
        export ERL_COMPILER_OPTIONS="\${ERL_COMPILER_OPTIONS:-${DEV_ERL_COMPILER_OPTIONS}}"
        export MIX_ENV="dev"
        export ELIXIR_EDITOR="true"
        export HEX_MIRROR="http://127.0.0.1:4098/hex"
        cd ${shQuote(WORKSPACE_APP_DIR)}
        setsid sh -c '
          echo $$ > ${PHX_SUPERVISOR_PID_FILE}
          CHILD_PID=""
          cleanup() {
            if [ -n "$CHILD_PID" ]; then
              kill -TERM "$CHILD_PID" 2>/dev/null || true
            fi
            rm -f ${PHX_PID_FILE} ${PHX_SUPERVISOR_PID_FILE}
            exit 0
          }
          trap cleanup TERM INT
          while true; do
            if [ -f ${PHX_RESTART_FLAG} ]; then
              sleep 0.2
              continue
            fi
            if [ -r ${PHX_ENV_FILE} ]; then
              unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB
              . ${PHX_ENV_FILE}
            fi
            cd ${WORKSPACE_APP_DIR} || { sleep 0.5; continue; }
            if [ -f ${PHX_NEED_COMPILE_FLAG} ]; then
              rm -f ${PHX_NEED_COMPILE_FLAG}
              mix phx.server &
            else
              mix phx.server --no-compile &
            fi
            CHILD_PID=$!
            echo "$CHILD_PID" > ${PHX_PID_FILE}
            wait "$CHILD_PID" || true
            CHILD_PID=""
            rm -f ${PHX_PID_FILE}
            if [ ! -f ${PHX_RESTART_FLAG} ]; then
              sleep 1
            fi
          done
        ' </dev/null >/tmp/phoenix.log 2>&1 &
      fi
    `;
    const res = await ctx.runExec(launchScript, "startPhoenixSupervisor");
    if (res.code !== 0) {
      throw new Error(res.stderr || "Failed to launch Phoenix server");
    }
  }

  async function pollPhoenixReady(timeoutMs = 30000) {
    const start = Date.now();
    const deadline = start + timeoutMs;

    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      ctx.assertNotDisposed("pollPhoenixReady");
      if (typeof ctx.fetchInVm === "function") {
        const ac = typeof AbortController === "function" ? new AbortController() : null;
        const attemptTimeoutMs = Math.max(1, Math.min(remaining, 5000));
        let attemptTimer = null;
        let abortListener = null;
        if (ac) {
          attemptTimer = setTimeout(() => ac.abort(), attemptTimeoutMs);
        }
        try {
          const fetchPromise = ctx.runFetchInVm(
            "http://127.0.0.1:4000/",
            ac ? { method: "GET", signal: ac.signal } : { method: "GET" },
            "pollPhoenixReady"
          );
          let r;
          if (ac) {
            r = await new Promise((resolve, reject) => {
              abortListener = () => {
                const abortErr = new Error("Phoenix readiness probe timed out");
                abortErr.name = "AbortError";
                reject(abortErr);
              };
              if (ac.signal.aborted) {
                abortListener();
                return;
              }
              ac.signal.addEventListener("abort", abortListener, { once: true });
              fetchPromise.then(resolve, reject);
            });
          } else {
            r = await fetchPromise;
          }
          if (r && r.status >= 100 && r.status < 600) {
            return { ok: true, status: r.status, ms: Date.now() - start };
          }
        } catch (err) {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        } finally {
          if (attemptTimer !== null) clearTimeout(attemptTimer);
          if (ac && abortListener) {
            ac.signal.removeEventListener("abort", abortListener);
          }
        }
      } else {
        const probeSec = Math.max(1, Math.min(5, Math.ceil(remaining / 1000)));
        const probe = await ctx.runExec(
          `if command -v timeout >/dev/null 2>&1; then timeout ${probeSec} bash -c 'exec 3<>/dev/tcp/127.0.0.1/4000 && printf "GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3 && head -n 1 <&3'; else bash -c 'exec 3<>/dev/tcp/127.0.0.1/4000 && printf "GET / HTTP/1.0\\r\\nHost: 127.0.0.1\\r\\n\\r\\n" >&3 && head -n 1 <&3'; fi 2>/dev/null || true`,
          "pollPhoenixReady"
        );
        if (probe.stdout && /^HTTP\/1\.[01]\s+\d{3}/.test(probe.stdout.trim())) {
          return { ok: true, ms: Date.now() - start };
        }
      }
      ctx.assertNotDisposed("pollPhoenixReady");
      const sleepMs = Math.min(250, deadline - Date.now());
      if (sleepMs <= 0) break;
      await new Promise((r) => setTimeout(r, sleepMs));
    }

    ctx.assertNotDisposed("pollPhoenixReady");
    const tail = await ctx.runExec("tail -n 30 /tmp/phoenix.log 2>/dev/null || true", "pollPhoenixReady");
    return {
      ok: false,
      ms: Date.now() - start,
      error: `Timed out waiting for Phoenix on 127.0.0.1:4000 after ${timeoutMs}ms`,
      logTail: tail.stdout || "",
    };
  }

  async function pauseAndUnlinkDeletedSqlite(project, label = "deletedDbPostCleanup") {
    if (ctx.isControllerDisposed() || !project || project.dbEngine !== "sqlite" || !project.dbDeleted) {
      return;
    }
    const postPause = await mcp.pauseDemoRepo().catch(() => ({ ok: false }));
    if (postPause?.ok && !ctx.isControllerDisposed()) {
      const sqlitePath = ctx.getSqlitePath(project);
      await ctx
        .runExec(
          `
        rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
        rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
      `,
          label
        )
        .catch(() => {});
    }
  }

  async function enforceDeletedSqliteAfterBoot(
    project,
    timeoutMs = 25000,
    label = "deletedDbPostCleanup"
  ) {
    if (ctx.isControllerDisposed() || !project || project.dbEngine !== "sqlite" || !project.dbDeleted) {
      return true;
    }
    const ready = await pollPhoenixReady(timeoutMs).catch(() => ({ ok: false }));
    if (ready?.ok && !ctx.isControllerDisposed()) {
      await pauseAndUnlinkDeletedSqlite(project, label);
    }
    return Boolean(ready?.ok);
  }

  async function _runMigrationsInternal({ onOutput = null } = {}) {
    ctx.assertNotDisposed("runMigrations");
    const outChunks = [];
    const forwardOutput = (chunk) => {
      if (typeof chunk === "string" && chunk) {
        outChunks.push(chunk);
        try {
          onOutput?.(chunk);
        } catch {}
      }
    };
    const migRes = await ctx.runStreamingShell(
      `
        set -e
        ${ctx.buildMixEnvHeader(ctx.state.activeProject)}
        mix ecto.migrate
      `,
      { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
    );
    const output = outChunks.join("") || [migRes.stdout, migRes.stderr].filter(Boolean).join("\n");
    return {
      ok: migRes.code === 0,
      exitCode: migRes.code,
      output,
    };
  }

  async function _restartPhoenixInternal({
    fetchDeps = false,
    forceDepsGet = false,
    cleanUnusedDeps = false,
    runMigrations = false,
    needCompile = false,
    skipStop = false,
    callerManagesRollback = false,
    onOutput = null,
    timeoutMs = 60000,
  } = {}) {
    ctx.assertNotDisposed("restartPhoenix");
    const t0 = Date.now();
    let combinedOutput = "";
    let startedSupervisor = false;

    const forwardOutput = (chunk, streamName) => {
      combinedOutput += chunk;
      if (typeof onOutput === "function" && !ctx.isControllerDisposed()) {
        try {
          onOutput(chunk, streamName);
        } catch {}
      }
    };

    const recoverSupervisorBestEffort = async () => {
      if (callerManagesRollback || startedSupervisor || ctx.isControllerDisposed()) return;
      await stopPhoenixProcess().catch(() => {});
      let recoveredSup = false;
      try {
        await startPhoenixSupervisor({ needCompile: false });
        recoveredSup = true;
      } catch {
        await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "restartPhoenixCleanup").catch(() => {});
      }
      startedSupervisor = true;
      if (
        recoveredSup &&
        ctx.state.activeProject.dbEngine === "sqlite" &&
        ctx.state.activeProject.dbDeleted &&
        !ctx.isControllerDisposed()
      ) {
        await enforceDeletedSqliteAfterBoot(
          ctx.state.activeProject,
          Math.min(timeoutMs, 25000),
          "restartPhoenixRecoveryDeletedDbCleanup"
        );
      }
    };

    try {
      if (!skipStop) {
        ctx.emitServerState("restarting", "Stopping Phoenix server...");
        await stopPhoenixProcess();
      }
      await ctx.writePhxEnvFile(ctx.state.activeProject);

      let restartAppName = null;
      const resolveRestartAppName = async () => {
        if (restartAppName) return restartAppName;
        const info = await ctx.inspectProjectRepoInternal().catch(() => null);
        restartAppName =
          info?.mixOtpApp && OTP_APP_RE.test(info.mixOtpApp)
            ? info.mixOtpApp
            : info?.otpApp && OTP_APP_RE.test(info.otpApp)
              ? info.otpApp
              : "demo";
        return restartAppName;
      };

      let compiledInRestart = false;
      if (fetchDeps || cleanUnusedDeps) {
        const cleanTasks = cleanUnusedDeps
          ? "deps.unlock --unused, deps.clean --unused --build, "
          : "";
        let mixDepBlock = "";
        if (fetchDeps && forceDepsGet) {
          mixDepBlock = `
            echo "PHX_RAN_DEPS_GET=1"
            mix do deps.get, ${cleanTasks}compile
          `;
        } else if (fetchDeps) {
          const skipFetchCmd = cleanUnusedDeps
            ? `mix do ${cleanTasks}compile`
            : 'echo "PHX_DEPS_OK_SKIP_PRECOMPILE=1"';
          mixDepBlock = `
            if ! mix deps.loadpaths --no-compile >/dev/null 2>&1; then
              echo "PHX_RAN_DEPS_GET=1"
              mix do deps.get, ${cleanTasks}compile
            else
              ${skipFetchCmd}
            fi
          `;
        } else {
          mixDepBlock = `
            mix do ${cleanTasks}compile
          `;
        }
        ctx.emitServerState(
          "fetching_deps",
          cleanUnusedDeps && !fetchDeps
            ? "Cleaning unused dependencies and compiling..."
            : "Checking dependencies and compiling..."
        );
        ctx.log(
          cleanUnusedDeps && !fetchDeps
            ? "Cleaning unused dependencies and running mix compile..."
            : "Checking dependencies and running mix compile..."
        );
        const depRes = await ctx.runStreamingShell(
          `
            set -e
            ${ctx.buildMixEnvHeader(ctx.state.activeProject)}
            ${mixDepBlock}
          `,
          { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
        );

        if (depRes.code !== 0) {
          const nifHint = detectNifCompilerError(combinedOutput || depRes.stderr || depRes.stdout);
          const errMsg = `mix deps.get / compile exited with code ${depRes.code}`;
          await recoverSupervisorBestEffort();
          ctx.emitServerState("error", nifHint || errMsg);
          return {
            ok: false,
            ms: Date.now() - t0,
            error: errMsg,
            nifHint,
            output: combinedOutput,
          };
        }
        const depStdout = String(depRes.stdout || "");
        const skippedPrecompile =
          fetchDeps &&
          !forceDepsGet &&
          !cleanUnusedDeps &&
          !depStdout.includes("PHX_RAN_DEPS_GET=1") &&
          depStdout.includes("PHX_DEPS_OK_SKIP_PRECOMPILE=1");
        compiledInRestart = !skippedPrecompile;

        if (!callerManagesRollback && !skippedPrecompile) {
          await ctx.persistExtraDepsToOpfs({ appName: await resolveRestartAppName() });
        }
      }

      if (runMigrations) {
        ctx.emitServerState("compiling", "Running mix ecto.migrate...");
        const migRes = await ctx.runStreamingShell(
          `
            set -e
            ${ctx.buildMixEnvHeader(ctx.state.activeProject)}
            mix ecto.migrate
          `,
          { cwd: WORKSPACE_APP_DIR, onOutput: forwardOutput }
        );
        if (migRes.code !== 0) {
          const errMsg = `mix ecto.migrate exited with code ${migRes.code}`;
          await recoverSupervisorBestEffort();
          ctx.emitServerState("error", errMsg);
          return {
            ok: false,
            ms: Date.now() - t0,
            error: errMsg,
            nifHint: null,
            output: combinedOutput,
          };
        }
      }

      ctx.emitServerState("starting", "Starting Phoenix server...");
      await startPhoenixSupervisor({
        needCompile: Boolean(needCompile || fetchDeps) && !compiledInRestart,
      });
      startedSupervisor = true;

      const ready = await pollPhoenixReady(timeoutMs);
      const totalMs = Date.now() - t0;
      if (!ready.ok) {
        ctx.emitServerState("error", ready.error);
        return {
          ok: false,
          ms: totalMs,
          error: ready.error,
          logTail: ready.logTail || "",
          nifHint: detectNifCompilerError(ready.logTail || combinedOutput),
          output: combinedOutput,
        };
      }

      if (
        ctx.state.activeProject.dbEngine === "sqlite" &&
        ctx.state.activeProject.dbDeleted &&
        !ctx.isControllerDisposed()
      ) {
        await pauseAndUnlinkDeletedSqlite(ctx.state.activeProject, "restartPhoenixDeletedDbCleanup");
      }

      if (ctx.state.activeSessionSecretKeyBase && !ctx.isControllerDisposed()) {
        await mcp
          .rotateBeamEntropyAndSecret({ secretKeyBase: ctx.state.activeSessionSecretKeyBase })
          .catch(() => {});
      }

      if (
        !callerManagesRollback &&
        ctx.state.opfsMounted &&
        ctx.state.workspaceInitOk &&
        (needCompile || fetchDeps) &&
        !ctx.isControllerDisposed()
      ) {
        await ctx
          .persistExtraDepsToOpfs({
            copyDeps: Boolean(fetchDeps),
            includeAppBuild: true,
            appName: await resolveRestartAppName(),
          })
          .catch((depErr) => {
            if (depErr?.code === "WORKSPACE_DISPOSED") throw depErr;
          });
      }

      ctx.emitServerState("ready", `Phoenix ready in ${totalMs} ms`);
      ctx.log(`Phoenix server ready in ${totalMs} ms`);
      return { ok: true, ms: totalMs, output: combinedOutput };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      const msg = err?.message || String(err);
      await recoverSupervisorBestEffort();
      ctx.emitServerState("error", msg);
      return {
        ok: false,
        ms: Date.now() - t0,
        error: msg,
        nifHint: detectNifCompilerError(combinedOutput || msg),
        output: combinedOutput,
      };
    } finally {
      if (!startedSupervisor && !callerManagesRollback && !ctx.isControllerDisposed()) {
        await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "restartPhoenixCleanup").catch(() => {});
      }
    }
  }

  async function _checkDepsSatisfiedInternal() {
    ctx.assertNotDisposed("checkDepsSatisfied");
    const script = [
      "set -u",
      ctx.buildMixEnvHeader(ctx.state.activeProject),
      `cd ${WORKSPACE_APP_DIR}`,
      'out="$(mix deps.check --no-compile 2>&1)"',
      "rc=$?",
      'if [ "$rc" -eq 0 ]; then',
      '  echo "DEPS_STATUS=OK"',
      'elif printf "%s\\n" "$out" | grep -qiE "not available|deps\\.get|out of date|diverged|locked at"; then',
      '  echo "DEPS_STATUS=NEEDS_FETCH"',
      "else",
      '  echo "DEPS_STATUS=NEEDS_COMPILE"',
      "fi",
    ].join("\n");
    const res = await ctx.runExec(script, "checkDepsSatisfied").catch(() => null);
    const out = String(res?.stdout || "");
    if (out.includes("DEPS_STATUS=OK")) return "ok";
    if (out.includes("DEPS_STATUS=NEEDS_COMPILE")) return "needs_compile";
    return "needs_fetch";
  }

  return {
    ...mcp,
    stopPhoenixProcess,
    startPhoenixSupervisor,
    pollPhoenixReady,
    pauseAndUnlinkDeletedSqlite,
    enforceDeletedSqliteAfterBoot,
    _checkDepsSatisfiedInternal,
    _runMigrationsInternal,
    _restartPhoenixInternal,
  };
}
