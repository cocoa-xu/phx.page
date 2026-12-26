// OPFS persistence cache for extra Hex dependencies (.opfs_deps), compiled
// dependency libs (.opfs_build), and SHA-256 verified OTP app BEAM artifacts.

import { WORKSPACE_SYNC_HELPERS_SH } from "./posix_sync_sh.js";
import { WORKSPACE_APP_DIR, shQuote } from "./validators.js";

export function createOpfsDepsCache(ctx) {
  async function persistExtraDepsToOpfs({
    copyDeps = true,
    force = false,
    includeAppBuild = false,
    appName = "demo",
  } = {}) {
    ctx.assertNotDisposed("persistExtraDepsToOpfs");
    if (!ctx.state.opfsMounted) {
      return { ok: true, skipped: "temporary" };
    }
    if (!ctx.state.workspaceInitOk && !force) {
      ctx.log("Skipping persistExtraDepsToOpfs (Workspace OPFS init has not completed)");
      return { ok: false, skipped: true };
    }
    const projDir = ctx.getProjectDir(ctx.state.activeProject);
    const safeAppName =
      typeof appName === "string" && /^[a-z][a-z0-9_]{0,62}$/.test(appName) ? appName : "demo";
    const activeEngine = ctx.state.activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";

    const copyDepsBlock = copyDeps
      ? `
      # Persist any newly fetched or version-drifted deps / compiled libs relative to /opt/phx/app
      if [ -d "$WORKSPACE_APP/deps" ] && [ ! -L "$WORKSPACE_APP/deps" ] && [ ! -L "$PROJ_DIR/.opfs_deps" ]; then
        mkdir -p "$PROJ_DIR/.opfs_deps"
        for d in "$WORKSPACE_APP"/deps/*; do
          [ -d "$d" ] && [ ! -L "$d" ] || continue
          name="$(basename "$d")"
          _needs_dep_persist=0
          if [ ! -d "/opt/phx/app/deps/$name" ]; then
            _needs_dep_persist=1
          elif [ ! -f "$d/.hex" ] || [ ! -f "/opt/phx/app/deps/$name/.hex" ] || ! cmp -s "$d/.hex" "/opt/phx/app/deps/$name/.hex"; then
            _needs_dep_persist=1
          fi
          if [ "$_needs_dep_persist" = "1" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$name" ]; then
            rm -rf -- "$PROJ_DIR/.opfs_deps/$name"
            cp -a -- "$d" "$PROJ_DIR/.opfs_deps/$name"
          fi
        done
      fi
      if [ -d "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build" ] && [ -d "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] && [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$PROJ_DIR/.opfs_build" ]; then
        mkdir -p "$PROJ_DIR/.opfs_build"
        for d in "$WORKSPACE_APP"/_build/dev/lib/*; do
          [ -d "$d" ] && [ ! -L "$d" ] || continue
          name="$(basename "$d")"
          if [ "$name" = "demo" ] || [ "$name" = ${shQuote(safeAppName)} ]; then continue; fi
          _needs_build_persist=0
          if [ ! -d "/opt/phx/app/_build/dev/lib/$name" ]; then
            _needs_build_persist=1
          elif [ -d "$PROJ_DIR/.opfs_deps/$name" ] && [ ! -L "$PROJ_DIR/.opfs_deps/$name" ]; then
            _needs_build_persist=1
          fi
          if [ "$_needs_build_persist" = "1" ] && [ ! -L "$PROJ_DIR/.opfs_build/$name" ] && [ -d "$d/ebin" ] && [ ! -L "$d/ebin" ]; then
            if [ -n "$(find -P "$d/ebin" -type l 2>/dev/null | head -n 1)" ]; then continue; fi
            _dep_stage="$PROJ_DIR/.opfs_build/.stage_dep_\${name}.$$"
            rm -rf -- "$_dep_stage"
            mkdir -p -- "$_dep_stage"
            if cp -a -- "$d/ebin" "$_dep_stage/ebin"; then
              if [ -d "$d/.mix" ] && [ ! -L "$d/.mix" ] && [ -z "$(find -P "$d/.mix" -type l 2>/dev/null | head -n 1)" ]; then
                cp -a -- "$d/.mix" "$_dep_stage/.mix" || true
              fi
              if [ -d "$d/include" ] && [ ! -L "$d/include" ] && [ -z "$(find -P "$d/include" -type l 2>/dev/null | head -n 1)" ]; then
                cp -a -- "$d/include" "$_dep_stage/include" || true
              fi
              rm -rf -- "$PROJ_DIR/.opfs_build/$name"
              mv -f -- "$_dep_stage" "$PROJ_DIR/.opfs_build/$name"
            else
              rm -rf -- "$_dep_stage"
            fi
          fi
        done
      fi`
      : "";

    const copyAppBuildBlock = includeAppBuild
      ? `
      # Persist compiled OTP app ebin/.mix (excluding Mix's priv symlink) + exact source+engine SHA-256 atomically
      _APP_NAME=${shQuote(safeAppName)}
      _APP_BUILD_DIR="$WORKSPACE_APP/_build/dev/lib/$_APP_NAME"
      if [ -d "$WORKSPACE_APP/_build" ] && [ ! -L "$WORKSPACE_APP/_build" ] \
        && [ -d "$WORKSPACE_APP/_build/dev" ] && [ ! -L "$WORKSPACE_APP/_build/dev" ] \
        && [ -d "$WORKSPACE_APP/_build/dev/lib" ] && [ ! -L "$WORKSPACE_APP/_build/dev/lib" ] \
        && [ -d "$_APP_BUILD_DIR/ebin" ] && [ ! -L "$_APP_BUILD_DIR" ] && [ ! -L "$_APP_BUILD_DIR/ebin" ] \
        && [ ! -L "$PROJ_DIR/.opfs_build" ] \
        && [ -z "$(find -P "$_APP_BUILD_DIR/ebin" -type l 2>/dev/null | head -n 1)" ]; then
        _pre_sha="$(compute_app_src_sha "$WORKSPACE_APP" ${shQuote(activeEngine)} 2>/dev/null || true)"
        if [ -n "$_pre_sha" ]; then
          mkdir -p "$PROJ_DIR/.opfs_build"
          _stage_dir="$PROJ_DIR/.opfs_build/.stage_${safeAppName}.$$"
          rm -rf -- "$_stage_dir"
          mkdir -p -- "$_stage_dir"
          _copy_ok=0
          if cp -a -- "$_APP_BUILD_DIR/ebin" "$_stage_dir/ebin"; then
            _copy_ok=1
            if [ -d "$_APP_BUILD_DIR/.mix" ] && [ ! -L "$_APP_BUILD_DIR/.mix" ] && [ -z "$(find -P "$_APP_BUILD_DIR/.mix" -type l 2>/dev/null | head -n 1)" ]; then
              cp -a -- "$_APP_BUILD_DIR/.mix" "$_stage_dir/.mix" || _copy_ok=0
            fi
          fi
          if [ "$_copy_ok" = "1" ]; then
            _post_sha="$(compute_app_src_sha "$WORKSPACE_APP" ${shQuote(activeEngine)} 2>/dev/null || true)"
            if [ "$_post_sha" = "$_pre_sha" ] && [ ! -L "$PROJ_DIR/.opfs_build/$_APP_NAME" ]; then
              rm -rf -- "$PROJ_DIR/.opfs_build/$_APP_NAME"
              mv -f -- "$_stage_dir" "$PROJ_DIR/.opfs_build/$_APP_NAME"
              if [ ! -L "$PROJ_DIR/.opfs_build/.app_src_sha" ] && [ ! -L "$PROJ_DIR/.opfs_build/.app_name" ]; then
                printf '%s\\n' "$_post_sha" > "$PROJ_DIR/.opfs_build/.app_src_sha.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_build/.app_src_sha.tmp.$$" "$PROJ_DIR/.opfs_build/.app_src_sha"
                printf '%s\\n' "$_APP_NAME" > "$PROJ_DIR/.opfs_build/.app_name.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_build/.app_name.tmp.$$" "$PROJ_DIR/.opfs_build/.app_name"
              fi
            else
              rm -rf -- "$_stage_dir"
            fi
          else
            rm -rf -- "$_stage_dir"
          fi
        fi
      fi`
      : "";

    const updateMixShaBlock = copyDeps || includeAppBuild
      ? `if [ ! -L "$PROJ_DIR/.opfs_deps/.mix_sha" ] && _mix_sha="$(compute_mix_sha "$WORKSPACE_APP" 2>/dev/null)" && [ -n "$_mix_sha" ]; then
        printf '%s\\n' "$_mix_sha" > "$PROJ_DIR/.opfs_deps/.mix_sha.tmp.$$" && mv -f -- "$PROJ_DIR/.opfs_deps/.mix_sha.tmp.$$" "$PROJ_DIR/.opfs_deps/.mix_sha"
      fi`
      : "";

    let execOk = false;
    await ctx
      .runExec(
        `
      set -e
      WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
      PROJ_DIR=${shQuote(projDir)}
      ${WORKSPACE_SYNC_HELPERS_SH}
      if [ ! -d "$PROJ_DIR" ] || [ -L "$PROJ_DIR" ]; then
        echo "Project OPFS directory missing ($PROJ_DIR)" >&2
        exit 1
      fi
      if [ -L "$PROJ_DIR/.opfs_deps" ]; then
        echo "Refusing symlinked .opfs_deps directory" >&2
        exit 1
      fi
      if [ -L "$PROJ_DIR/.opfs_build" ]; then
        echo "Refusing symlinked .opfs_build directory" >&2
        exit 1
      fi
      mkdir -p "$PROJ_DIR/.opfs_deps"
      if is_safe_contained_path "$WORKSPACE_APP" "mix.exs" && [ -f "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$WORKSPACE_APP/mix.exs" ] && [ ! -L "$PROJ_DIR/mix.exs" ]; then
        cp -a -- "$WORKSPACE_APP/mix.exs" "$PROJ_DIR/mix.exs"
      fi
      if is_safe_contained_path "$WORKSPACE_APP" "mix.lock" && [ -f "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$WORKSPACE_APP/mix.lock" ] && [ ! -L "$PROJ_DIR/mix.lock" ]; then
        cp -a -- "$WORKSPACE_APP/mix.lock" "$PROJ_DIR/mix.lock"
      fi
      ${copyDepsBlock}
      ${copyAppBuildBlock}
      ${updateMixShaBlock}
      sync 2>/dev/null || true
    `,
        "persistExtraDepsToOpfs"
      )
      .then((res) => {
        execOk = !res || res.code === 0;
      })
      .catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
        ctx.log(`Persist extra deps warning (${err.message})`);
      });
    if (execOk && typeof ctx.syncVm === "function" && !ctx.isControllerDisposed()) {
      await Promise.resolve(ctx.syncVm()).catch(() => false);
    }
  }

  return { persistExtraDepsToOpfs };
}
