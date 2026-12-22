// Shared mix.lock backup/restore and patch-plan assembly helpers for
// SQLite <-> PostgreSQL 17 engine switching.

import { WORKSPACE_SYNC_HELPERS_SH } from "./posix_sync_sh.js";
import { patchLegacyBlankHomeLive } from "./project_templates.js";
import { WORKSPACE_APP_DIR, shQuote } from "./validators.js";

export async function backupMixLock(ctx, backupPath) {
  const bakRes = await ctx.runExec(
    `
        set -e
        WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
        BAK=${shQuote(backupPath)}
        ${WORKSPACE_SYNC_HELPERS_SH}
        rm -f -- "$BAK"
        if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
          cp -p -- "$WORKSPACE_APP/mix.lock" "$BAK"
          echo "MIX_LOCK_BACKED_UP=1"
        else
          echo "MIX_LOCK_BACKED_UP=0"
        fi
      `,
    "switchDatabaseEngineBackupMixLock"
  );
  return {
    backedUp: bakRes.stdout.includes("MIX_LOCK_BACKED_UP=1"),
    absentBefore: bakRes.stdout.includes("MIX_LOCK_BACKED_UP=0"),
  };
}

export async function restoreMixLock(ctx, backupPath, { backedUp, absentBefore }) {
  if (backedUp) {
    const tmpLock = `${WORKSPACE_APP_DIR}/mix.lock.phx_tmp.${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    await ctx
      .runExec(
        `
          set -e
          WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
          BAK=${shQuote(backupPath)}
          TMP=${shQuote(tmpLock)}
          ${WORKSPACE_SYNC_HELPERS_SH}
          if [ -f "$BAK" ] && is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ ! -L "$WORKSPACE_APP/mix.lock" ] && [ ! -d "$WORKSPACE_APP/mix.lock" ]; then
            cp -p -- "$BAK" "$TMP" && mv -f -- "$TMP" "$WORKSPACE_APP/mix.lock" || { rm -f -- "$TMP"; exit 1; }
          fi
        `,
        "switchDatabaseEngineRestoreMixLock"
      )
      .catch(() => {});
  } else if (absentBefore) {
    await ctx
      .runExec(
        `
          WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
          ${WORKSPACE_SYNC_HELPERS_SH}
          if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ]; then
            rm -f -- "$WORKSPACE_APP/mix.lock"
          fi
        `,
        "switchDatabaseEngineCleanupNewMixLock"
      )
      .catch(() => {});
  }
}

export async function buildSwitchPatchPlan(ctx, repoInfo, { repoPatch, devPatch, testPatch, mixPatch }) {
  const patchPlan = [];
  if (repoPatch.changed) {
    patchPlan.push({
      relPath: repoInfo.repoFile,
      absPath: `${WORKSPACE_APP_DIR}/${repoInfo.repoFile}`,
      original: repoInfo.repoExContent,
      next: repoPatch.content,
    });
  }
  if (devPatch.changed) {
    patchPlan.push({
      relPath: "config/dev.exs",
      absPath: `${WORKSPACE_APP_DIR}/config/dev.exs`,
      original: repoInfo.devExsContent,
      next: devPatch.content,
    });
  }
  if (repoInfo.hasTestExs && testPatch.changed) {
    patchPlan.push({
      relPath: "config/test.exs",
      absPath: `${WORKSPACE_APP_DIR}/config/test.exs`,
      original: repoInfo.testExsContent,
      next: testPatch.content,
    });
  }
  if (mixPatch.changed) {
    patchPlan.push({
      relPath: "mix.exs",
      absPath: `${WORKSPACE_APP_DIR}/mix.exs`,
      original: repoInfo.mixExsContent,
      next: mixPatch.content,
    });
  }
  if (repoInfo.otpApp === "demo") {
    const homeLiveOrig = await ctx.readOptionalWorkspaceText("lib/demo_web/live/home_live.ex");
    if (homeLiveOrig) {
      const homePatch = patchLegacyBlankHomeLive(homeLiveOrig);
      if (homePatch.changed) {
        patchPlan.push({
          relPath: "lib/demo_web/live/home_live.ex",
          absPath: `${WORKSPACE_APP_DIR}/lib/demo_web/live/home_live.ex`,
          original: homeLiveOrig,
          next: homePatch.content,
        });
      }
    }
  }
  return patchPlan;
}
