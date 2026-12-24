defmodule DemoWeb.FastDevChecks do
  @moduledoc """
  Dirty-gated dev plug replacing unconditional `Phoenix.CodeReloader` and
  `Phoenix.Ecto.CheckRepoStatus` execution on every HTTP request.

  Steady-state requests with no filesystem or repo changes skip both checks
  after verifying cached file/directory metadata via raw `:prim_file` stats.

  Correctness invariants
    * Any edit, creation, deletion, rename, or backdated mtime under watched
      source/config/migration paths is detected synchronously on the next
      request, including same-second same-size in-place overwrites (using
      Git-style racily-clean content hashing when `mtime` or `ctime` is in
      the current wall-clock second).
    * Compilation errors (halted/error responses or raised exceptions) and
      repo status errors (`PendingMigrationError`, `StorageNotCreatedError`)
      never mark the cache clean, so subsequent requests keep retrying until
      resolved.
    * Repo restarts (PID changes), SQLite database file drops/swaps (inode
      changes), and external `mix compile` runs (manifest changes) invalidate
      their respective cached checks immediately.
  """

  @behaviour Plug

  require Record

  Record.defrecordp(
    :file_info,
    Record.extract(:file_info, from_lib: "kernel/include/file.hrl")
  )

  @compile {:no_warn_undefined, [Ecto.Migrator, Mix.Project, Mix.Tasks.Compile.Elixir]}

  @table __MODULE__.Cache
  @cache_version 1
  @max_walk_depth 32

  @doc """
  Initializes plug options. Kept O(1) because Phoenix dev mode runs `init/1`
  on every request (`plug_init_mode: :runtime`).
  """
  @impl true
  def init(opts) do
    code_reloader? = Keyword.get(opts, :code_reloader, true)
    check_repo_status? = Keyword.get(opts, :check_repo_status, true)

    reloader_opts =
      if code_reloader? do
        Phoenix.CodeReloader.init(opts)
      else
        opts
      end

    repo_opts =
      if check_repo_status? and not Keyword.has_key?(opts, :repos) do
        Phoenix.Ecto.CheckRepoStatus.init(opts)
      else
        opts
      end

    %{
      cache_key: Keyword.get(opts, :cache_key, :default),
      otp_app: Keyword.get(opts, :otp_app),
      code_reloader?: code_reloader?,
      check_repo_status?: check_repo_status?,
      watch_paths: Keyword.get(opts, :watch_paths),
      manifest_paths: Keyword.get(opts, :manifest_paths),
      repos: Keyword.get(opts, :repos),
      migration_paths: Keyword.get(opts, :migration_paths),
      code_reloader_plug: Keyword.get(opts, :code_reloader_plug, &Phoenix.CodeReloader.call/2),
      repo_status_plug: Keyword.get(opts, :repo_status_plug, &Phoenix.Ecto.CheckRepoStatus.call/2),
      now_fun: Keyword.get(opts, :now_fun),
      reloader_opts: reloader_opts,
      repo_opts: repo_opts
    }
  end

  @impl true
  def call(conn, config) do
    conn = maybe_reload_code(conn, config)

    if conn.halted do
      conn
    else
      maybe_check_repo_status(conn, config)
    end
  end

  @doc """
  Invalidates both code reloader and repo status caches for `cache_key`.
  """
  def invalidate(cache_key \\ :default) do
    invalidate_code(cache_key)
    invalidate_repo_status(cache_key)
    :ok
  end

  @doc """
  Invalidates the code reloader cache for `cache_key`.
  """
  def invalidate_code(cache_key \\ :default) do
    delete_entry({:code, cache_key})
  end

  @doc """
  Invalidates the repo status cache for `cache_key`.
  """
  def invalidate_repo_status(cache_key \\ :default) do
    delete_entry({:repo, cache_key})
  end

  @doc false
  def cache_entry(kind, cache_key \\ :default) when kind in [:code, :repo] do
    case :ets.whereis(@table) do
      :undefined -> :miss
      tid -> lookup_entry(tid, {kind, cache_key})
    end
  end

  ## Code reloader gate

  defp maybe_reload_code(conn, %{code_reloader?: false}), do: conn

  defp maybe_reload_code(conn, config) do
    table = ensure_table()
    ets_key = {:code, config.cache_key}
    now = now_sec(config)

    case lookup_entry(table, ets_key) do
      {:ok,
       %{
         roots: roots,
         snap: snap,
         manifests: manifests,
         baseline_sec: base_sec
       } = cached} ->
        cond do
          not snap.has_racy and now >= base_sec and fast_unchanged?(snap) and
              manifests_unchanged?(manifests) ->
            conn

          snap.has_racy or now < base_sec ->
            cutoff = min(base_sec, now)
            verify_snap = scan_tree(roots, cutoff)

            if verify_snap == snap and manifests_unchanged?(manifests) do
              maybe_promote_code(table, ets_key, cached, verify_snap, now)
              conn
            else
              fresh_roots = resolve_code_roots(config)
              fresh_manifests = resolve_manifest_paths(config)

              pre_snap =
                if fresh_roots == roots do
                  normalize_snapshot(verify_snap, now)
                else
                  scan_tree(fresh_roots, now)
                end

              run_code_reloader(conn, config, table, ets_key, fresh_roots, fresh_manifests, pre_snap, now)
            end

          true ->
            fresh_roots = resolve_code_roots(config)
            fresh_manifests = resolve_manifest_paths(config)
            pre_snap = scan_tree(fresh_roots, now)
            run_code_reloader(conn, config, table, ets_key, fresh_roots, fresh_manifests, pre_snap, now)
        end

      :miss ->
        roots = resolve_code_roots(config)
        manifest_paths = resolve_manifest_paths(config)
        pre_snap = scan_tree(roots, now)
        run_code_reloader(conn, config, table, ets_key, roots, manifest_paths, pre_snap, now)
    end
  end

  defp run_code_reloader(conn, config, table, ets_key, roots, manifest_paths, pre_snap, now) do
    :ets.delete(table, ets_key)
    conn = config.code_reloader_plug.(conn, config.reloader_opts)

    if clean_conn?(conn) do
      entry = %{
        roots: roots,
        manifest_paths: manifest_paths,
        snap: pre_snap,
        manifests: stat_manifests(manifest_paths),
        baseline_sec: now
      }

      :ets.insert(table, {ets_key, {@cache_version, entry}})
    end

    conn
  end

  defp maybe_promote_code(table, ets_key, cached, verify_snap, now) do
    if verify_snap.max_ts < now do
      promoted = normalize_snapshot(verify_snap, now)
      entry = %{cached | snap: promoted, baseline_sec: now}
      :ets.insert(table, {ets_key, {@cache_version, entry}})
    end
  end

  ## Repo status gate

  defp maybe_check_repo_status(conn, %{check_repo_status?: false}), do: conn

  defp maybe_check_repo_status(conn, config) do
    repos = resolve_repos(config)

    if repos == [] do
      conn
    else
      table = ensure_table()
      ets_key = {:repo, config.cache_key}
      now = now_sec(config)
      repo_states = Enum.map(repos, fn repo -> {repo, Process.whereis(repo)} end)

      case lookup_entry(table, ets_key) do
        {:ok,
         %{
           repo_states: ^repo_states,
           mig_roots: cached_mig_roots,
           mig_snap: mig_snap,
           db_files: db_files,
           baseline_sec: base_sec
         } = cached} ->
          mig_roots =
            if is_function(config.migration_paths, 1) do
              resolve_migration_dirs(repo_states, config)
            else
              cached_mig_roots
            end

          cond do
            mig_roots != cached_mig_roots ->
              fresh_db_files = resolve_sqlite_db_files(repo_states)
              pre_snap = scan_tree(mig_roots, now)
              run_repo_check(conn, config, table, ets_key, repo_states, mig_roots, pre_snap, fresh_db_files, now)

            not mig_snap.has_racy and now >= base_sec and
                db_files_unchanged?(db_files) and fast_unchanged?(mig_snap) ->
              conn

            (mig_snap.has_racy or now < base_sec) and db_files_unchanged?(db_files) ->
              cutoff = min(base_sec, now)
              verify_snap = scan_tree(mig_roots, cutoff)

              if verify_snap == mig_snap do
                maybe_promote_repo(table, ets_key, cached, verify_snap, now)
                conn
              else
                pre_snap = normalize_snapshot(verify_snap, now)
                run_repo_check(conn, config, table, ets_key, repo_states, mig_roots, pre_snap, db_files, now)
              end

            true ->
              fresh_db_files = resolve_sqlite_db_files(repo_states)
              pre_snap = scan_tree(mig_roots, now)
              run_repo_check(conn, config, table, ets_key, repo_states, mig_roots, pre_snap, fresh_db_files, now)
          end

        _ ->
          mig_roots = resolve_migration_dirs(repo_states, config)
          db_files = resolve_sqlite_db_files(repo_states)
          pre_snap = scan_tree(mig_roots, now)
          run_repo_check(conn, config, table, ets_key, repo_states, mig_roots, pre_snap, db_files, now)
      end
    end
  end

  defp run_repo_check(conn, config, table, ets_key, repo_states, mig_roots, pre_snap, db_files, now) do
    :ets.delete(table, ets_key)
    conn = config.repo_status_plug.(conn, config.repo_opts)

    if clean_conn?(conn) do
      entry = %{
        repo_states: repo_states,
        mig_roots: mig_roots,
        mig_snap: pre_snap,
        db_files: db_files,
        baseline_sec: now
      }

      :ets.insert(table, {ets_key, {@cache_version, entry}})
    end

    conn
  end

  defp maybe_promote_repo(table, ets_key, cached, verify_snap, now) do
    if verify_snap.max_ts < now do
      promoted = normalize_snapshot(verify_snap, now)
      entry = %{cached | mig_snap: promoted, baseline_sec: now}
      :ets.insert(table, {ets_key, {@cache_version, entry}})
    end
  end

  ## Path resolution (called lazily on cache miss only)

  defp resolve_code_roots(%{watch_paths: paths}) when is_list(paths) do
    paths |> Enum.map(&to_string/1) |> Enum.uniq()
  end

  defp resolve_code_roots(_config) do
    base_roots =
      if mix_available?() do
        mix_config = Mix.Project.config()
        elixirc_paths = mix_config[:elixirc_paths] || ["lib"]
        lockfile = mix_config[:lockfile] || "mix.lock"
        build_path = Mix.Project.build_path(mix_config)
        cwd = File.cwd!()

        extra_config_files =
          Mix.Project.config_files()
          |> Enum.reject(&String.starts_with?(&1, build_path))
          |> Enum.map(&Path.relative_to(&1, cwd))
          |> Enum.reject(&covered_by_dir?(&1, "config"))

        elixirc_paths ++ ["config", "mix.exs", lockfile, "priv/gettext"] ++ extra_config_files
      else
        ["lib", "config", "mix.exs", "mix.lock", "priv/gettext"]
      end

    base_roots |> Enum.map(&to_string/1) |> Enum.uniq()
  end

  defp resolve_manifest_paths(%{manifest_paths: paths}) when is_list(paths) do
    paths |> Enum.map(&to_string/1) |> Enum.uniq()
  end

  defp resolve_manifest_paths(_config) do
    if mix_available?() and Code.ensure_loaded?(Mix.Tasks.Compile.Elixir) do
      Mix.Tasks.Compile.Elixir.manifests() |> Enum.map(&to_string/1) |> Enum.uniq()
    else
      []
    end
  rescue
    _ -> []
  end

  defp resolve_repos(%{repos: repos}) when is_list(repos), do: repos

  defp resolve_repos(%{otp_app: otp_app}) when is_atom(otp_app) do
    Application.get_env(otp_app, :ecto_repos, [])
  end

  defp resolve_repos(_config), do: []

  defp resolve_migration_dirs(repo_states, config) do
    for {repo, pid} <- repo_states,
        is_pid(pid),
        dir <- repo_migration_dirs(repo, config) do
      to_string(dir)
    end
    |> Enum.uniq()
  end

  defp repo_migration_dirs(repo, %{migration_paths: fun}) when is_function(fun, 1) do
    List.wrap(fun.(repo))
  end

  defp repo_migration_dirs(repo, _config) do
    if Code.ensure_loaded?(Ecto.Migrator) do
      [Ecto.Migrator.migrations_path(repo)]
    else
      []
    end
  rescue
    _ -> []
  end

  defp resolve_sqlite_db_files(repo_states) do
    for {repo, pid} <- repo_states,
        is_pid(pid),
        db_path = sqlite_db_path(repo),
        is_binary(db_path) do
      stat_db_file(db_path)
    end
  end

  defp sqlite_db_path(repo) do
    if Code.ensure_loaded?(repo) and function_exported?(repo, :__adapter__, 0) and
         repo.__adapter__() == Ecto.Adapters.SQLite3 and function_exported?(repo, :config, 0) do
      case repo.config()[:database] do
        path when is_binary(path) and path != "" and path != ":memory:" -> path
        _ -> nil
      end
    else
      nil
    end
  rescue
    _ -> nil
  end

  defp covered_by_dir?(path, dir) do
    path == dir or String.starts_with?(path, dir <> "/")
  end

  defp mix_available? do
    Code.ensure_loaded?(Mix.Project) and Process.whereis(Mix.ProjectStack) != nil
  end

  ## Filesystem tree scanner & fast stat verifier

  defp scan_tree(roots, cutoff) do
    worklist = Enum.map(roots, fn path -> {path, 0} end)
    walk(worklist, cutoff, [], [], [], [], MapSet.new(), 0)
  end

  defp walk([], cutoff, dirs, files, others, missing, _seen, max_ts) do
    %{
      dirs: Enum.sort(dirs),
      files: Enum.sort(files),
      others: Enum.sort(others),
      missing: Enum.sort(missing),
      max_ts: max_ts,
      has_racy: max_ts >= cutoff
    }
  end

  defp walk([{path, depth} | rest], cutoff, dirs, files, others, missing, seen, max_ts) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(size: size, type: :regular, mtime: mtime, ctime: ctime, inode: inode)} ->
        entry_ts = max(mtime, ctime)
        hash = if entry_ts >= cutoff, do: file_hash(path), else: nil

        walk(
          rest,
          cutoff,
          dirs,
          [{path, size, mtime, ctime, inode, hash} | files],
          others,
          missing,
          seen,
          max(max_ts, entry_ts)
        )

      {:ok,
       file_info(
         type: :directory,
         mtime: mtime,
         ctime: ctime,
         major_device: maj,
         minor_device: min,
         inode: inode
       )} ->
        dir_id = {maj, min, inode}
        entry_ts = max(mtime, ctime)

        if depth >= @max_walk_depth or MapSet.member?(seen, dir_id) do
          walk(
            rest,
            cutoff,
            [{path, mtime, ctime, inode} | dirs],
            files,
            others,
            missing,
            seen,
            max(max_ts, entry_ts)
          )
        else
          seen = MapSet.put(seen, dir_id)

          case :prim_file.list_dir(path) do
            {:ok, entries} ->
              children = for entry <- entries, do: {join_child(path, entry), depth + 1}

              walk(
                children ++ rest,
                cutoff,
                [{path, mtime, ctime, inode} | dirs],
                files,
                others,
                missing,
                seen,
                max(max_ts, entry_ts)
              )

            {:error, _} ->
              walk(rest, cutoff, dirs, files, others, [path | missing], seen, max_ts)
          end
        end

      {:ok, file_info(size: size, type: type, mtime: mtime, ctime: ctime, inode: inode)} ->
        entry_ts = max(mtime, ctime)

        walk(
          rest,
          cutoff,
          dirs,
          files,
          [{path, type, size, mtime, ctime, inode} | others],
          missing,
          seen,
          max(max_ts, entry_ts)
        )

      {:error, _} ->
        walk(rest, cutoff, dirs, files, others, [path | missing], seen, max_ts)
    end
  end

  defp normalize_snapshot(snap, cutoff) do
    files =
      Enum.map(snap.files, fn {path, size, mtime, ctime, inode, hash} ->
        if mtime >= cutoff or ctime >= cutoff do
          {path, size, mtime, ctime, inode, hash}
        else
          {path, size, mtime, ctime, inode, nil}
        end
      end)

    %{snap | files: files, has_racy: snap.max_ts >= cutoff}
  end

  defp fast_unchanged?(%{dirs: dirs, files: files, others: others, missing: missing}) do
    dirs_unchanged?(dirs) and
      files_unchanged?(files) and
      others_unchanged?(others) and
      missing_unchanged?(missing)
  end

  defp dirs_unchanged?([]), do: true

  defp dirs_unchanged?([{path, mtime, ctime, inode} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: :directory, mtime: ^mtime, ctime: ^ctime, inode: ^inode)} ->
        dirs_unchanged?(rest)

      _ ->
        false
    end
  end

  defp files_unchanged?([]), do: true

  defp files_unchanged?([{path, size, mtime, ctime, inode, nil} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: :regular, size: ^size, mtime: ^mtime, ctime: ^ctime, inode: ^inode)} ->
        files_unchanged?(rest)

      _ ->
        false
    end
  end

  defp files_unchanged?(_), do: false

  defp others_unchanged?([]), do: true

  defp others_unchanged?([{path, type, size, mtime, ctime, inode} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: ^type, size: ^size, mtime: ^mtime, ctime: ^ctime, inode: ^inode)} ->
        others_unchanged?(rest)

      _ ->
        false
    end
  end

  defp missing_unchanged?([]), do: true

  defp missing_unchanged?([path | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:error, _} -> missing_unchanged?(rest)
      _ -> false
    end
  end

  defp stat_manifests(paths) do
    Enum.map(paths, fn path ->
      case :prim_file.read_file_info(path, time: :posix) do
        {:ok, file_info(size: size, type: type, mtime: mtime, ctime: ctime, inode: inode)} ->
          {path, type, size, mtime, ctime, inode}

        {:error, _} ->
          {path, :missing}
      end
    end)
  end

  defp manifests_unchanged?([]), do: true

  defp manifests_unchanged?([{path, :missing} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:error, _} -> manifests_unchanged?(rest)
      _ -> false
    end
  end

  defp manifests_unchanged?([{path, type, size, mtime, ctime, inode} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: ^type, size: ^size, mtime: ^mtime, ctime: ^ctime, inode: ^inode)} ->
        manifests_unchanged?(rest)

      _ ->
        false
    end
  end

  defp stat_db_file(path) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: type, major_device: maj, minor_device: min, inode: inode)} ->
        {path, type, maj, min, inode}

      {:error, _} ->
        {path, :missing}
    end
  end

  defp db_files_unchanged?([]), do: true

  defp db_files_unchanged?([{path, :missing} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:error, _} -> db_files_unchanged?(rest)
      _ -> false
    end
  end

  defp db_files_unchanged?([{path, type, maj, min, inode} | rest]) do
    case :prim_file.read_file_info(path, time: :posix) do
      {:ok, file_info(type: ^type, major_device: ^maj, minor_device: ^min, inode: ^inode)} ->
        db_files_unchanged?(rest)

      _ ->
        false
    end
  end

  defp file_hash(path) do
    case :prim_file.read_file(path) do
      {:ok, bin} -> :erlang.md5(bin)
      {:error, _} -> :unreadable
    end
  end

  defp join_child(dir, entry) do
    case :unicode.characters_to_binary(entry) do
      name when is_binary(name) -> dir <> "/" <> name
      _ -> :filename.join(dir, entry)
    end
  end

  ## Helpers & ETS lifecycle

  defp clean_conn?(%Plug.Conn{halted: false, status: status}) when is_nil(status) or status < 400,
    do: true

  defp clean_conn?(_), do: false

  defp now_sec(%{now_fun: nil}), do: System.system_time(:second)
  defp now_sec(%{now_fun: fun}), do: fun.()

  defp ensure_table do
    case :ets.whereis(@table) do
      :undefined ->
        try do
          tid = :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
          # Hand table ownership to an OTP stdlib process so neither short-lived
          # HTTP request exits nor hot-reloading this module destroys the cache.
          owner = :erlang.spawn(:timer, :sleep, [:infinity])
          :ets.give_away(tid, owner, :ok)
          tid
        rescue
          ArgumentError ->
            @table
        end

      tid ->
        tid
    end
  end

  defp lookup_entry(table, key) do
    case :ets.lookup(table, key) do
      [{^key, {@cache_version, entry}}] -> {:ok, entry}
      _ -> :miss
    end
  rescue
    ArgumentError -> :miss
  end

  defp delete_entry(key) do
    case :ets.whereis(@table) do
      :undefined -> :ok
      tid -> :ets.delete(tid, key)
    end

    :ok
  rescue
    ArgumentError -> :ok
  end
end
