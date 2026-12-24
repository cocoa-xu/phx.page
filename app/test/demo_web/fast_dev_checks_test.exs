defmodule DemoWeb.FastDevChecksTest do
  use ExUnit.Case, async: true

  import Plug.Test
  import Plug.Conn

  alias DemoWeb.FastDevChecks

  defmodule FakeSqliteRepo do
    def __adapter__, do: Ecto.Adapters.SQLite3

    def config do
      [database: Process.get(:fake_sqlite_db_path, ":memory:")]
    end
  end

  defmodule FakeDownAdapter do
    def storage_status(config) do
      case Keyword.get(config, :status_agent) do
        pid when is_pid(pid) -> Agent.get(pid, & &1)
        _ -> :up
      end
    end
  end

  defmodule FakeStorageRepo do
    def __adapter__, do: FakeDownAdapter

    def config do
      [status_agent: Process.get(:fake_storage_status_agent)]
    end
  end

  setup do
    tmp_root =
      Path.join(
        System.tmp_dir!(),
        "fast_dev_checks_test_#{System.unique_integer([:positive, :monotonic])}"
      )

    lib_dir = Path.join(tmp_root, "lib")
    config_dir = Path.join(tmp_root, "config")
    mig_dir = Path.join(tmp_root, "priv/repo/migrations")
    File.mkdir_p!(lib_dir)
    File.mkdir_p!(config_dir)
    File.mkdir_p!(mig_dir)

    sample_ex = Path.join(lib_dir, "sample.ex")
    File.write!(sample_ex, "defmodule Sample, do: def v, do: 1\n")
    File.write!(Path.join(config_dir, "dev.exs"), "import Config\n")
    File.write!(Path.join(mig_dir, "20261224000001_init.exs"), "defmodule M1, do: nil\n")

    cache_key = {:test_case, make_ref()}

    on_exit(fn ->
      FastDevChecks.invalidate(cache_key)
      File.rm_rf!(tmp_root)
    end)

    %{
      tmp_root: tmp_root,
      lib_dir: lib_dir,
      config_dir: config_dir,
      mig_dir: mig_dir,
      sample_ex: sample_ex,
      cache_key: cache_key
    }
  end

  defp new_counter do
    {:ok, agent} = Agent.start_link(fn -> 0 end)
    agent
  end

  defp bump(counter) do
    Agent.get_and_update(counter, fn n -> {n + 1, n + 1} end)
  end

  defp count(counter) do
    Agent.get(counter, & &1)
  end

  defp start_dummy_repo(name) do
    {:ok, pid} = Agent.start_link(fn -> :ok end, name: name)
    pid
  end

  defp build_conn do
    conn(:get, "/")
    |> put_private(:phoenix_endpoint, DemoWeb.Endpoint)
  end

  test "skips both CodeReloader and CheckRepoStatus on unchanged requests and promotes out of racy state", %{
    lib_dir: lib_dir,
    config_dir: config_dir,
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    repo_hits = new_counter()
    repo_name = :"FakeRepoUnchanged_#{System.unique_integer([:positive])}"
    _repo_pid = start_dummy_repo(repo_name)

    base_sec = System.system_time(:second)
    {:ok, clock} = Agent.start_link(fn -> base_sec end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir, config_dir],
        manifest_paths: [],
        repos: [repo_name],
        migration_paths: fn ^repo_name -> [mig_dir] end,
        now_fun: fn -> Agent.get(clock, & &1) end,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    # First request runs both checks
    conn1 = FastDevChecks.call(build_conn(), opts)
    refute conn1.halted
    assert count(code_hits) == 1
    assert count(repo_hits) == 1

    # Immediate repeat request skips both
    conn2 = FastDevChecks.call(build_conn(), opts)
    refute conn2.halted
    assert count(code_hits) == 1
    assert count(repo_hits) == 1

    # Advance clock past the racy second -> promotes to has_racy: false without re-running checks
    Agent.update(clock, fn _ -> base_sec + 2 end)
    conn3 = FastDevChecks.call(build_conn(), opts)
    refute conn3.halted
    assert count(code_hits) == 1
    assert count(repo_hits) == 1

    assert {:ok, %{snap: %{has_racy: false}}} = FastDevChecks.cache_entry(:code, cache_key)
    assert {:ok, %{mig_snap: %{has_racy: false}}} = FastDevChecks.cache_entry(:repo, cache_key)

    # Steady-state fast path keeps skipping both
    for _ <- 1..5 do
      c = FastDevChecks.call(build_conn(), opts)
      refute c.halted
    end

    assert count(code_hits) == 1
    assert count(repo_hits) == 1
  end

  test "detects immediate same-second same-size in-place edit and post-promotion edits without triggering repo check", %{
    lib_dir: lib_dir,
    mig_dir: mig_dir,
    sample_ex: sample_ex,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    repo_hits = new_counter()
    repo_name = :"FakeRepoEdit_#{System.unique_integer([:positive])}"
    _repo_pid = start_dummy_repo(repo_name)

    base_sec = System.system_time(:second)
    {:ok, clock} = Agent.start_link(fn -> base_sec end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [],
        repos: [repo_name],
        migration_paths: fn ^repo_name -> [mig_dir] end,
        now_fun: fn -> Agent.get(clock, & &1) end,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    # Initial warm call
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1
    assert count(repo_hits) == 1

    # Same-millisecond, same-second, exact-same-byte-length in-place overwrite!
    before_stat = File.stat!(sample_ex, time: :posix)
    content_v2 = "defmodule Sample, do: def v, do: 2\n"
    assert byte_size(content_v2) == before_stat.size
    File.write!(sample_ex, content_v2)
    after_stat = File.stat!(sample_ex, time: :posix)
    assert after_stat.size == before_stat.size
    assert after_stat.inode == before_stat.inode

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2
    assert count(repo_hits) == 1

    # Unchanged again -> skipped
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2

    # Promote to fast stat-only mode, then edit in-place with newer mtime
    Agent.update(clock, fn _ -> base_sec + 5 end)
    FastDevChecks.call(build_conn(), opts)
    assert {:ok, %{snap: %{has_racy: false}}} = FastDevChecks.cache_entry(:code, cache_key)
    assert count(code_hits) == 2

    File.write!(sample_ex, "defmodule Sample, do: def v, do: 300\n")
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 3
    assert count(repo_hits) == 1
  end

  test "catches same-second edit that happens right before clock ticks into next second", %{
    lib_dir: lib_dir,
    sample_ex: sample_ex,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    # Pin sample_ex mtime/ctime and fake clock to the exact same second
    stat = File.stat!(sample_ex, time: :posix)
    t0 = max(stat.mtime, stat.ctime)
    {:ok, clock} = Agent.start_link(fn -> t0 end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [],
        check_repo_status: false,
        now_fun: fn -> Agent.get(clock, & &1) end,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end
      )

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1
    assert {:ok, %{snap: %{has_racy: true}}} = FastDevChecks.cache_entry(:code, cache_key)

    # Same-size in-place edit while OS timestamp is still t0
    File.write!(sample_ex, "defmodule Sample, do: def v, do: 9\n")

    # Next request arrives after clock advances to t0 + 1; must NOT promote past the edit!
    Agent.update(clock, fn _ -> t0 + 1 end)
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2

    # Subsequent unchanged request at t0 + 2 promotes cleanly without reloading
    Agent.update(clock, fn _ -> t0 + 2 end)
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2
    assert {:ok, %{snap: %{has_racy: false}}} = FastDevChecks.cache_entry(:code, cache_key)
  end

  test "detects file creation, nested directory creation, deletion, missing root creation, and backdated touch", %{
    tmp_root: tmp_root,
    lib_dir: lib_dir,
    sample_ex: sample_ex,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    missing_root = Path.join(tmp_root, "priv/gettext")

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir, missing_root],
        manifest_paths: [],
        check_repo_status: false,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end
      )

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1

    # Add new file in lib/
    added = Path.join(lib_dir, "added.ex")
    File.write!(added, "defmodule Added, do: :ok\n")
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2

    # Add nested subdir + file in lib/
    nested_dir = Path.join(lib_dir, "nested")
    File.mkdir_p!(nested_dir)
    nested_file = Path.join(nested_dir, "deep.ex")
    File.write!(nested_file, "defmodule Deep, do: :ok\n")
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 3

    # Delete added file in same second
    File.rm!(added)
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 4

    # Create previously missing watched root
    File.mkdir_p!(missing_root)
    File.write!(Path.join(missing_root, "default.pot"), "msgid \"\"\n")
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 5

    # Backdate mtime of existing file (must still trigger because mtime & ctime changed)
    File.touch!(sample_ex, {{2020, 1, 1}, {0, 0, 0}})
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 6

    # Unchanged now -> skipped
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 6
  end

  test "detects external compile manifest updates even when source files did not change", %{
    tmp_root: tmp_root,
    lib_dir: lib_dir,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    manifest = Path.join(tmp_root, "compile.elixir")
    File.write!(manifest, "manifest_v1")

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [manifest],
        check_repo_status: false,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end
      )

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1

    # Simulate external `mix compile --force` updating manifest
    File.write!(manifest, "manifest_v2_longer")
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2

    # Next request skips again
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 2
  end

  test "compile error from real Phoenix.CodeReloader never marks cache clean and skips CheckRepoStatus", %{
    lib_dir: lib_dir,
    mig_dir: mig_dir,
    sample_ex: sample_ex,
    cache_key: cache_key
  } do
    reload_hits = new_counter()
    repo_hits = new_counter()
    {:ok, fail_mode} = Agent.start_link(fn -> true end)
    repo_name = :"FakeRepoCompileErr_#{System.unique_integer([:positive])}"
    _repo_pid = start_dummy_repo(repo_name)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [],
        repos: [repo_name],
        migration_paths: fn ^repo_name -> [mig_dir] end,
        reloader: fn _endpoint, _opts ->
          bump(reload_hits)

          if Agent.get(fail_mode, & &1) do
            {:error, "== Compilation error in file lib/sample.ex ==\n** (SyntaxError) boom"}
          else
            :ok
          end
        end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    # Request 1 fails compilation -> 500 halted conn, CheckRepoStatus skipped, cache NOT marked clean
    conn1 = FastDevChecks.call(build_conn(), opts)
    assert conn1.halted
    assert conn1.status == 500
    assert conn1.resp_body =~ "Compilation error"
    assert count(reload_hits) == 1
    assert count(repo_hits) == 0
    assert FastDevChecks.cache_entry(:code, cache_key) == :miss

    # Request 2 with NO file changes STILL retries Phoenix.CodeReloader and STILL returns 500
    conn2 = FastDevChecks.call(build_conn(), opts)
    assert conn2.halted
    assert conn2.status == 500
    assert count(reload_hits) == 2
    assert count(repo_hits) == 0

    # Fix compile error -> Request 3 compiles cleanly and runs CheckRepoStatus
    Agent.update(fail_mode, fn _ -> false end)
    conn3 = FastDevChecks.call(build_conn(), opts)
    refute conn3.halted
    assert count(reload_hits) == 3
    assert count(repo_hits) == 1

    # Request 4 skips both
    conn4 = FastDevChecks.call(build_conn(), opts)
    refute conn4.halted
    assert count(reload_hits) == 3
    assert count(repo_hits) == 1

    # Break after clean state, then revert to exact previous content -> MUST still retry!
    original = File.read!(sample_ex)
    File.write!(sample_ex, original <> "# broken syntax (\n")
    Agent.update(fail_mode, fn _ -> true end)

    conn5 = FastDevChecks.call(build_conn(), opts)
    assert conn5.halted
    assert conn5.status == 500
    assert count(reload_hits) == 4
    assert FastDevChecks.cache_entry(:code, cache_key) == :miss

    # Revert file back to exact original content and fix error
    File.write!(sample_ex, original)
    Agent.update(fail_mode, fn _ -> false end)

    conn6 = FastDevChecks.call(build_conn(), opts)
    refute conn6.halted
    assert count(reload_hits) == 5
  end

  test "raised exception in CodeReloader clears cache so subsequent request retries", %{
    lib_dir: lib_dir,
    sample_ex: sample_ex,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    {:ok, should_raise} = Agent.start_link(fn -> false end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [],
        check_repo_status: false,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          if Agent.get(should_raise, & &1), do: raise("compiler crashed")
          conn
        end
      )

    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 1

    File.write!(sample_ex, "defmodule Sample, do: :broken\n")
    Agent.update(should_raise, fn _ -> true end)

    assert_raise RuntimeError, "compiler crashed", fn ->
      FastDevChecks.call(build_conn(), opts)
    end

    assert count(code_hits) == 2
    assert FastDevChecks.cache_entry(:code, cache_key) == :miss

    # Even without editing file again, next request retries
    Agent.update(should_raise, fn _ -> false end)
    FastDevChecks.call(build_conn(), opts)
    assert count(code_hits) == 3
  end

  test "real Phoenix.Ecto.CheckRepoStatus PendingMigrationError never marks clean and retries until migrated", %{
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    mig_fn_hits = new_counter()
    {:ok, pending} = Agent.start_link(fn -> true end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        otp_app: :demo,
        code_reloader: false,
        migration_paths: fn _repo -> [mig_dir] end,
        mock_migrations_fn: fn _repo, _dirs, _mig_opts ->
          bump(mig_fn_hits)

          if Agent.get(pending, & &1) do
            [{:down, 20261224000001, "create_widgets"}]
          else
            [{:up, 20261224000001, "create_widgets"}]
          end
        end
      )

    # Request 1 raises Plug.Conn.WrapperError wrapping PendingMigrationError
    err1 =
      assert_raise Plug.Conn.WrapperError, fn ->
        FastDevChecks.call(build_conn(), opts)
      end

    assert %Phoenix.Ecto.PendingMigrationError{} = err1.reason
    assert count(mig_fn_hits) == 1
    assert FastDevChecks.cache_entry(:repo, cache_key) == :miss

    # Request 2 with NO filesystem changes STILL raises PendingMigrationError
    err2 =
      assert_raise Plug.Conn.WrapperError, fn ->
        FastDevChecks.call(build_conn(), opts)
      end

    assert %Phoenix.Ecto.PendingMigrationError{} = err2.reason
    assert count(mig_fn_hits) == 2

    # Run migration -> Request 3 succeeds and caches clean
    Agent.update(pending, fn _ -> false end)
    conn3 = FastDevChecks.call(build_conn(), opts)
    refute conn3.halted
    assert count(mig_fn_hits) == 3

    # Request 4 skips CheckRepoStatus completely
    conn4 = FastDevChecks.call(build_conn(), opts)
    refute conn4.halted
    assert count(mig_fn_hits) == 3

    # Adding a new migration file immediately re-runs CheckRepoStatus and raises again
    Agent.update(pending, fn _ -> true end)
    new_mig = Path.join(mig_dir, "20261224000002_add_tags.exs")
    File.write!(new_mig, "defmodule M2, do: nil\n")

    err5 =
      assert_raise Plug.Conn.WrapperError, fn ->
        FastDevChecks.call(build_conn(), opts)
      end

    assert %Phoenix.Ecto.PendingMigrationError{} = err5.reason
    assert count(mig_fn_hits) == 4
  end

  test "real Phoenix.Ecto.CheckRepoStatus StorageNotCreatedError never marks clean and retries until created", %{
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    mig_fn_hits = new_counter()
    {:ok, status_agent} = Agent.start_link(fn -> :down end)
    Process.put(:fake_storage_status_agent, status_agent)
    _repo_pid = start_dummy_repo(FakeStorageRepo)

    # Register a temporary otp_app key so real Phoenix.Ecto.CheckRepoStatus.call/2 picks up FakeStorageRepo
    tmp_app = :"fake_storage_app_#{System.unique_integer([:positive])}"
    Application.put_env(tmp_app, :ecto_repos, [FakeStorageRepo])

    on_exit(fn ->
      Application.delete_env(tmp_app, :ecto_repos)
    end)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        otp_app: tmp_app,
        code_reloader: false,
        migration_paths: fn FakeStorageRepo -> [mig_dir] end,
        mock_migrations_fn: fn FakeStorageRepo, _dirs, _mig_opts ->
          bump(mig_fn_hits)

          if Agent.get(status_agent, & &1) == :down do
            raise "storage does not exist"
          else
            [{:up, 20261224000001, "init"}]
          end
        end
      )

    err1 =
      assert_raise Plug.Conn.WrapperError, fn ->
        FastDevChecks.call(build_conn(), opts)
      end

    assert %Phoenix.Ecto.StorageNotCreatedError{} = err1.reason
    assert count(mig_fn_hits) == 1
    assert FastDevChecks.cache_entry(:repo, cache_key) == :miss

    # Second request with NO filesystem changes STILL raises StorageNotCreatedError
    err2 =
      assert_raise Plug.Conn.WrapperError, fn ->
        FastDevChecks.call(build_conn(), opts)
      end

    assert %Phoenix.Ecto.StorageNotCreatedError{} = err2.reason
    assert count(mig_fn_hits) == 2

    # Once DB storage is created -> succeeds and caches clean
    Agent.update(status_agent, fn _ -> :up end)
    conn3 = FastDevChecks.call(build_conn(), opts)
    refute conn3.halted
    assert count(mig_fn_hits) == 3

    # Subsequent unchanged request skips CheckRepoStatus
    conn4 = FastDevChecks.call(build_conn(), opts)
    refute conn4.halted
    assert count(mig_fn_hits) == 3
  end

  test "init/1 requires :otp_app when check_repo_status is enabled without explicit :repos" do
    assert_raise KeyError, ~r/:otp_app/, fn ->
      FastDevChecks.init([])
    end
  end

  test "re-runs CheckRepoStatus on repo PID restart, repo startup, and migration file add/edit/delete", %{
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    repo_hits = new_counter()
    repo_name = :"FakeRepoLifecycle_#{System.unique_integer([:positive])}"

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        code_reloader: false,
        repos: [repo_name],
        migration_paths: fn ^repo_name -> [mig_dir] end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    # Repo not started yet -> runs once, caches {repo_name, nil}
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 1
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 1

    # Repo starts -> PID changes nil -> pid1 -> triggers CheckRepoStatus
    pid1 = start_dummy_repo(repo_name)
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 2
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 2

    # Repo restarts with a new PID -> triggers CheckRepoStatus
    Agent.stop(pid1)
    pid2 = start_dummy_repo(repo_name)
    refute pid1 == pid2
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 3
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 3

    # Same-second same-size edit to existing migration file -> triggers CheckRepoStatus
    mig_file = Path.join(mig_dir, "20261224000001_init.exs")
    File.write!(mig_file, "defmodule M9, do: nil\n")
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 4

    # Deleting a migration file -> triggers CheckRepoStatus
    File.rm!(mig_file)
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 5

    # Unchanged now -> skips
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 5
  end

  test "SQLite DB file drop or inode swap triggers CheckRepoStatus, while in-place writes do not", %{
    tmp_root: tmp_root,
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    repo_hits = new_counter()
    db_path = Path.join(tmp_root, "fake_dev.db")
    File.write!(db_path, "sqlite-header-v1")
    Process.put(:fake_sqlite_db_path, db_path)
    _pid = start_dummy_repo(FakeSqliteRepo)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        code_reloader: false,
        repos: [FakeSqliteRepo],
        migration_paths: fn FakeSqliteRepo -> [mig_dir] end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    # First check caches clean
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 1

    # Normal in-place SQL write changes mtime & size but keeps same inode -> MUST NOT invalidate!
    {:ok, io} = File.open(db_path, [:append])
    IO.binwrite(io, "-appended-row-data")
    File.close(io)

    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 1

    # Deleting DB file (`mix ecto.drop` / `rm`) -> MUST trigger CheckRepoStatus!
    File.rm!(db_path)
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 2

    # Recreating DB file (new inode) -> MUST trigger CheckRepoStatus!
    File.write!(db_path, "sqlite-header-v2")
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 3

    # Subsequent unchanged request skips
    FastDevChecks.call(build_conn(), opts)
    assert count(repo_hits) == 3
  end

  test "manual invalidation helpers selectively reset code or repo caches", %{
    lib_dir: lib_dir,
    mig_dir: mig_dir,
    cache_key: cache_key
  } do
    code_hits = new_counter()
    repo_hits = new_counter()
    repo_name = :"FakeRepoInvalidate_#{System.unique_integer([:positive])}"
    _repo_pid = start_dummy_repo(repo_name)

    opts =
      FastDevChecks.init(
        cache_key: cache_key,
        watch_paths: [lib_dir],
        manifest_paths: [],
        repos: [repo_name],
        migration_paths: fn ^repo_name -> [mig_dir] end,
        code_reloader_plug: fn conn, _ ->
          bump(code_hits)
          conn
        end,
        repo_status_plug: fn conn, _ ->
          bump(repo_hits)
          conn
        end
      )

    FastDevChecks.call(build_conn(), opts)
    assert {count(code_hits), count(repo_hits)} == {1, 1}

    FastDevChecks.invalidate_code(cache_key)
    FastDevChecks.call(build_conn(), opts)
    assert {count(code_hits), count(repo_hits)} == {2, 1}

    FastDevChecks.invalidate_repo_status(cache_key)
    FastDevChecks.call(build_conn(), opts)
    assert {count(code_hits), count(repo_hits)} == {2, 2}

    FastDevChecks.invalidate(cache_key)
    FastDevChecks.call(build_conn(), opts)
    assert {count(code_hits), count(repo_hits)} == {3, 3}
  end
end
