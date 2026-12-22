defmodule Demo.BoardStateTest do
  use Demo.DataCase, async: false

  alias Demo.BoardState

  setup do
    BoardState.subscribe()
    :ok
  end

  test "supervision tree keeps Demo.Repo directly under Demo.Supervisor and nests WebSupervisor" do
    top_children = Supervisor.which_children(Demo.Supervisor) |> Enum.map(&elem(&1, 0))
    assert Demo.Repo in top_children
    assert Demo.WebSupervisor in top_children
    refute Demo.BoardState in top_children

    web_children = Supervisor.which_children(Demo.WebSupervisor) |> Enum.map(&elem(&1, 0))
    assert Enum.member?(web_children, Demo.BoardState)
    assert Enum.member?(web_children, DemoWeb.Endpoint)
    assert Enum.any?(web_children, fn id -> id == Phoenix.PubSub.Supervisor or id == Demo.PubSub end)
  end

  test "cluster_aware?/0, get_state/0, and fetch_state/0 report healthy and partitioned state honestly" do
    assert BoardState.cluster_aware?() == true

    state = BoardState.get_state()
    assert state.counter == 0
    assert state.db_partitioned == false
    assert is_integer(state.online) and state.online >= 0
    assert {:ok, %{counter: 0}} = BoardState.fetch_state()

    # Must NEVER silently return counter: 0 when partitioned
    :persistent_term.put(:phx_cluster_primary, :pending)
    partitioned_state = BoardState.get_state()
    assert partitioned_state.counter == nil
    assert partitioned_state.db_partitioned == true
    assert {:error, :primary_unreachable} = BoardState.fetch_state()
  end

  test "join/1, join_presence/1, online_count/0, and process DOWN cleanup broadcast presence" do
    baseline = BoardState.online_count()

    peer =
      spawn(fn ->
        receive do
          :stop -> :ok
        end
      end)

    assert BoardState.join_presence(peer) == baseline + 1
    assert_receive {:online_updated, count} when count == baseline + 1

    # Joining twice with the same pid is idempotent
    joined = BoardState.join(peer)
    assert joined.online == baseline + 1
    assert joined.db_partitioned == false
    assert BoardState.online_count() == baseline + 1

    send(peer, :stop)
    assert_receive {:online_updated, ^baseline}, 1_000
    assert BoardState.online_count() == baseline
  end

  test "adjust_counter/1 updates DB, uses broadcast_from without self-echo, and propagates partition errors" do
    parent = self()

    # Spawn a peer subscriber to verify cross-subscriber delivery
    peer =
      spawn_link(fn ->
        BoardState.subscribe()
        send(parent, :peer_subscribed)

        receive do
          {:counter_updated, val} -> send(parent, {:peer_got_counter, val})
        after
          1_000 -> send(parent, :peer_timeout)
        end
      end)

    assert_receive :peer_subscribed

    assert {:ok, 3} = BoardState.adjust_counter(3)
    # Caller must NOT receive self-echo thanks to broadcast_from
    refute_receive {:counter_updated, _}, 50
    # Peer subscriber MUST receive the update
    assert_receive {:peer_got_counter, 3}, 1_000
    assert BoardState.get_state().counter == 3
    refute Process.alive?(peer)

    :persistent_term.put(:phx_cluster_primary, :pending)
    assert {:error, :primary_unreachable} = BoardState.adjust_counter(1)
    refute_receive {:counter_updated, _}, 50
  end

  test "enable_cluster_sync/0 returns :ok and broadcasts :board_reconciled" do
    assert :ok = BoardState.enable_cluster_sync()
    assert_receive :board_reconciled
  end

  test "mixed-version 3-tuple and 5-tuple peer sync with map guards and norm/1 compatibility" do
    # Partial legacy GenServer state map must normalize cleanly via norm/1
    assert {:reply, 0, normalized} = BoardState.handle_call(:online_count, {self(), make_ref()}, %{})
    assert normalized.refs == %{}
    assert normalized.pids == %{}
    assert normalized.peer_online == %{}

    # 3-tuple, valid 5-tuple, invalid non-map 5-tuple, and unknown messages must not crash
    for msg <- [
          {:peer_presence, :"unknown@127.0.0.1", 2},
          {:peer_sync_hello, :"unknown@127.0.0.1", 2},
          {:peer_sync_hello, :"unknown@127.0.0.1", 2, %{}, %{}},
          {:peer_sync_hello, :"unknown@127.0.0.1", 2, :not_a_map, :not_a_map},
          {:peer_sync_ack, :"unknown@127.0.0.1", 2},
          {:peer_sync_ack, :"unknown@127.0.0.1", 2, %{}, %{}},
          {:peer_sync_ack, :"unknown@127.0.0.1", 2, :not_a_map, :not_a_map},
          :unrecognized_message
        ] do
      assert {:noreply, _next_state} = BoardState.handle_info(msg, normalized)
    end

    # :nodeup and :nodedown broadcast ONLY :board_reconciled (not duplicate :tasks_updated)
    assert {:noreply, _} = BoardState.handle_info({:nodeup, :"peer@127.0.0.1"}, normalized)
    assert_receive :board_reconciled
    refute_receive :tasks_updated, 50

    with_peer = %{normalized | peer_online: %{:"peer@127.0.0.1" => 3}}
    assert {:noreply, after_down} = BoardState.handle_info({:nodedown, :"peer@127.0.0.1"}, with_peer)
    assert after_down.peer_online == %{}
    assert_receive {:online_updated, 0}
    assert_receive :board_reconciled
    refute_receive :tasks_updated, 50
  end
end
