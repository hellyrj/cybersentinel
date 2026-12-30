
import copy
from uuid import uuid4

import pytest

from cybersentinel.blue_team.event_store import SQLiteEventStore



def make_event(
    *,
    capture_session_id=None,
    transport_protocol="TCP",
    event_type="tcp_packet",
    observed_at="2026-12-30T10:00:00Z",
):
    return {
        "schema_version": "1.0",
        "event_id": str(uuid4()),
        "capture_session_id": capture_session_id or str(uuid4()),
        "observed_at": observed_at,
        "source": {
            "ip": "192.168.1.10",
            "port": 45000,
        },
        "destination": {
            "ip": "192.168.1.20",
            "port": 8080,
        },
        "transport_protocol": transport_protocol,
        "event_type": event_type,
        "protocol_metadata": {},
        "processing_status": "processed",
    }



@pytest.fixture
def store(tmp_path):
    database_path = tmp_path / "events.db"

    with SQLiteEventStore(database_path) as event_store:
        yield event_store


def test_stores_one_event(store):
    event = make_event()

    assert store.store_event(event) is True
    assert store.count_events() == 1


def test_retrieves_stored_event(store):
    event = make_event()

    store.store_event(event)

    result = store.query_events()

    assert len(result) == 1
    assert result[0] == event


def test_prevents_duplicate_event_ids(store):
    event = make_event()

    assert store.store_event(event) is True
    assert store.store_event(event) is False

    assert store.count_events() == 1


def test_stores_multiple_events(store):
    events = [make_event() for _ in range(3)]

    inserted = store.store_events(events)

    assert inserted == 3
    assert store.count_events() == 3


def test_ignores_duplicates_in_batch(store):
    event = make_event()

    inserted = store.store_events([event, event])

    assert inserted == 1
    assert store.count_events() == 1


def test_filters_by_capture_session(store):
    session_id = str(uuid4())

    matching = make_event(capture_session_id=session_id)
    unrelated = make_event()

    store.store_events([matching, unrelated])

    result = store.query_events(
        capture_session_id=session_id
    )

    assert result == [matching]


def test_filters_by_transport_protocol(store):
    tcp_event = make_event(transport_protocol="TCP")
    udp_event = make_event(transport_protocol="UDP")

    store.store_events([tcp_event, udp_event])

    result = store.query_events(
        transport_protocol="UDP"
    )

    assert result == [udp_event]


def test_filters_by_event_type(store):
    tcp_event = make_event(event_type="tcp_packet")
    dns_event = make_event(event_type="dns_query")

    store.store_events([tcp_event, dns_event])

    result = store.query_events(event_type="dns_query")

    assert result == [dns_event]


def test_filters_by_time_range(store):
    earlier = make_event(
        observed_at="2026-12-30T09:00:00Z"
    )
    middle = make_event(
        observed_at="2026-12-30T10:00:00Z"
    )
    later = make_event(
        observed_at="2026-12-30T11:00:00Z"
    )

    store.store_events([earlier, middle, later])

    result = store.query_events(
        start_time="2026-12-30T09:30:00Z",
        end_time="2026-12-30T10:30:00Z",
    )

    assert result == [middle]


def test_applies_limit(store):
    events = [
        make_event(
            observed_at=f"2026-12-30T10:0{i}:00Z"
        )
        for i in range(3)
    ]

    store.store_events(events)

    result = store.query_events(limit=2)

    assert len(result) == 2


def test_rejects_invalid_limit(store):
    with pytest.raises(ValueError):
        store.query_events(limit=0)


def test_rejects_invalid_event(store):
    invalid_event = make_event()
    del invalid_event["event_id"]

    with pytest.raises(Exception):
        store.store_event(invalid_event)

    assert store.count_events() == 0


def test_batch_is_atomic_when_event_is_invalid(store):
    valid_event = make_event()
    invalid_event = make_event()
    invalid_event["transport_protocol"] = "INVALID"

    with pytest.raises(Exception):
        store.store_events([valid_event, invalid_event])

    assert store.count_events() == 0


def test_context_manager_closes_database(tmp_path):
    database_path = tmp_path / "context.db"

    with SQLiteEventStore(database_path) as event_store:
        connection = event_store._connection

    with pytest.raises(Exception):
        connection.execute("SELECT 1")


def test_stored_events_are_independent_of_original_dict(store):
    event = make_event()
    original = copy.deepcopy(event)

    store.store_event(event)

    event["status"] = "modified"

    result = store.query_events()

    assert result[0] == original
