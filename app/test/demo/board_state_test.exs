defmodule Demo.BoardStateTest do
  use Demo.DataCase, async: false

  alias Demo.BoardState

  @topic "board"

  setup do
    Phoenix.PubSub.subscribe(Demo.PubSub, @topic)
    :ok
  end

  test "cluster_aware?/0 and get_state/0 return expected structure" do
    assert BoardState.cluster_aware?() == true
    state = BoardState.get_state()
    assert is_integer(state.counter)
    assert is_integer(state.online) and state.online >= 0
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
    assert BoardState.join(peer).online == baseline + 1
    assert BoardState.online_count() == baseline + 1

    send(peer, :stop)
    assert_receive {:online_updated, ^baseline}, 1_000
    assert BoardState.online_count() == baseline
  end

  test "adjust_counter/1 updates DB, broadcasts update, and propagates partition errors" do
    assert {:ok, 3} = BoardState.adjust_counter(3)
    assert_receive {:counter_updated, 3}
    assert BoardState.get_state().counter == 3

    :persistent_term.put(:phx_cluster_primary, :pending)
    assert {:error, :primary_unreachable} = BoardState.adjust_counter(1)
    refute_receive {:counter_updated, _}, 50
  end

  test "enable_cluster_sync/0 returns :ok and broadcasts :board_reconciled" do
    assert :ok = BoardState.enable_cluster_sync()
    assert_receive :board_reconciled
  end

  test "mixed-version 3-tuple and 5-tuple peer sync and norm/1 compatibility" do
    # Partial legacy GenServer state map must normalize cleanly via norm/1
    assert {:reply, 0, normalized} = BoardState.handle_call(:online_count, {self(), make_ref()}, %{})
    assert normalized.refs == %{}
    assert normalized.pids == %{}
    assert normalized.peer_online == %{}

    # 3-tuple and 5-tuple peer sync messages from disconnected nodes must not crash
    for msg <- [
          {:peer_presence, :"unknown@127.0.0.1", 2},
          {:peer_sync_hello, :"unknown@127.0.0.1", 2},
          {:peer_sync_hello, :"unknown@127.0.0.1", 2, %{}, %{}},
          {:peer_sync_ack, :"unknown@127.0.0.1", 2},
          {:peer_sync_ack, :"unknown@127.0.0.1", 2, %{}, %{}},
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
