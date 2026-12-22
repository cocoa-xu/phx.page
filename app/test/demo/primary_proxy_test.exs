defmodule Demo.PrimaryProxyTest do
  use Demo.DataCase, async: false

  alias Demo.PrimaryProxy

  test "route/0 classifies nil, local node, :pending, and disconnected remote nodes" do
    :persistent_term.erase(:phx_cluster_primary)
    assert PrimaryProxy.route() == :local

    :persistent_term.put(:phx_cluster_primary, node())
    assert PrimaryProxy.route() == :local

    :persistent_term.put(:phx_cluster_primary, :pending)
    assert PrimaryProxy.route() == :unreachable

    :persistent_term.put(:phx_cluster_primary, :"offline_peer@127.0.0.1")
    assert PrimaryProxy.route() == :unreachable
  end

  test "db_unavailable_error?/1 narrows Postgrex and Exqlite errors to availability failures only" do
    assert PrimaryProxy.db_unavailable_error?(%DBConnection.ConnectionError{message: "tcp closed"})
    assert PrimaryProxy.db_unavailable_error?(%Postgrex.Error{postgres: nil})
    assert PrimaryProxy.db_unavailable_error?(%Postgrex.Error{postgres: %{code: :cannot_connect_now}})
    assert PrimaryProxy.db_unavailable_error?(%Postgrex.Error{postgres: %{code: :connection_failure}})
    assert PrimaryProxy.db_unavailable_error?(%Postgrex.Error{postgres: %{code: :read_only_sql_transaction}})

    assert PrimaryProxy.db_unavailable_error?(%Postgrex.Error{
             postgres: %{code: :query_canceled, message: "canceling statement due to statement timeout"}
           })

    assert PrimaryProxy.db_unavailable_error?(%Exqlite.Error{message: "database is locked"})
    assert PrimaryProxy.db_unavailable_error?(%Exqlite.Error{message: "database is busy"})

    refute PrimaryProxy.db_unavailable_error?(%Ecto.QueryError{message: "bad query"})
    refute PrimaryProxy.db_unavailable_error?(%Postgrex.Error{postgres: %{code: :unique_violation}})
    refute PrimaryProxy.db_unavailable_error?(%Exqlite.Error{message: "UNIQUE constraint failed"})
    refute PrimaryProxy.db_unavailable_error?(%RuntimeError{message: "boom"})
  end

  test "fk_violation_error?/1, missing_table_error?/1, and db_unavailable_exit?/1 classify accurately" do
    assert PrimaryProxy.fk_violation_error?(%Postgrex.Error{postgres: %{code: :foreign_key_violation}})
    assert PrimaryProxy.fk_violation_error?(%Exqlite.Error{message: "FOREIGN KEY constraint failed"})
    refute PrimaryProxy.fk_violation_error?(%Exqlite.Error{message: "database is locked"})

    assert PrimaryProxy.missing_table_error?(%Postgrex.Error{postgres: %{code: :undefined_table}})
    assert PrimaryProxy.missing_table_error?(%Exqlite.Error{message: "no such table: board_counters"})
    refute PrimaryProxy.missing_table_error?(%Exqlite.Error{message: "database is locked"})

    assert PrimaryProxy.db_unavailable_exit?(:timeout)
    assert PrimaryProxy.db_unavailable_exit?(:noproc)
    assert PrimaryProxy.db_unavailable_exit?(:noconnection)
    assert PrimaryProxy.db_unavailable_exit?({:shutdown, :closed})
    refute PrimaryProxy.db_unavailable_exit?(:normal)
  end
end
