from app.models.operations import Stage
from app.store.operations import OperationStore


def test_create_get_list_transition_delete(tmp_path):
    store = OperationStore(tmp_path / "db" / "platform.db")
    op = store.create("a" * 32, "shop", "zip", {"file_count": 3}, "received")
    assert op.status == Stage.RECEIVED and op.source == {"file_count": 3}

    store.transition("a" * 32, Stage.FAILED, "boom", error="build failed")
    detail = store.get("a" * 32)
    assert detail.status == Stage.FAILED and detail.error == "build failed"
    assert [e.stage for e in detail.events] == [Stage.RECEIVED, Stage.FAILED]

    store.create("b" * 32, "other", "zip", {}, "received")
    assert [o.name for o in store.list()] == ["other", "shop"]
    assert len(store.list(limit=1)) == 1

    assert store.delete("a" * 32) is True
    assert store.get("a" * 32) is None
    assert store.delete("a" * 32) is False


def test_data_survives_a_new_store_instance(tmp_path):
    OperationStore(tmp_path / "p.db").create("c" * 32, "x", "zip", {}, "received")
    assert OperationStore(tmp_path / "p.db").get("c" * 32).name == "x"
