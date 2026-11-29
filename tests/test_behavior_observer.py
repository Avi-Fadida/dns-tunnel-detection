from behavior_observer import BehaviorObserver
from dns_sentinel.dns_events import Query


def test_observer_flags_burst_of_new_subdomains_separately():
    observer = BehaviorObserver(max_groups=4, max_names=32)
    results = []
    for index in range(12):
        query = Query(100 + index, "192.0.2.10", "192.0.2.53", f"n{index}.example.com", "A")
        results.append(observer.process(query))

    evidence = results[-1]
    assert evidence is not None
    assert evidence["domain"] == "example.com"
    assert evidence["new_names"] == 12
    assert evidence["seconds"] == 60


def test_repeated_subdomain_does_not_count_as_new():
    observer = BehaviorObserver()
    query = Query(100, "192.0.2.10", "192.0.2.53", "repeat.example.com", "A")

    assert observer.process(query) is None
    assert observer.process(Query(101, query.client, query.server, query.name, query.qtype)) is None


def test_observer_cooldown_suppresses_a_second_burst():
    observer = BehaviorObserver(max_groups=4, max_names=64)
    first_results = [observer.process(Query(100 + i, "192.0.2.10", "192.0.2.53",
                                            f"first{i}.example.com", "A")) for i in range(12)]
    assert first_results[-1] is not None

    second_results = [observer.process(Query(112 + i, "192.0.2.10", "192.0.2.53",
                                             f"second{i}.example.com", "A")) for i in range(12)]

    assert all(result is None for result in second_results)


def test_observer_state_is_bounded():
    observer = BehaviorObserver(max_groups=1, max_names=1)
    observer.process(Query(1, "192.0.2.1", "192.0.2.53", "a.example.com"))
    observer.process(Query(2, "192.0.2.1", "192.0.2.53", "b.other.net"))

    assert len(observer.groups) == 1
    assert observer.group_evictions == 1


def test_observer_rejects_non_positive_state_limits():
    import pytest

    with pytest.raises(ValueError, match="state limits"):
        BehaviorObserver(max_groups=0)
