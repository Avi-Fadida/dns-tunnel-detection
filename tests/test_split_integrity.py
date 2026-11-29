import pytest

from split_integrity import (
    fingerprint_sessions,
    merge_fingerprints,
    overlap_counts,
    require_capture_disjoint,
    require_disjoint,
)


def test_fingerprints_are_stable_opaque_and_canonicalize_domains():
    first = fingerprint_sessions([["a.example.com", "b.example.com"]])
    reordered = fingerprint_sessions([["B.EXAMPLE.COM.", "a.example.com"]])

    assert first == reordered
    assert len(first["domains"]) == 1
    assert len(first["names"]) == 2
    assert first["domains"][0] != "example.com"


def test_overlap_detects_domain_and_session_leakage():
    train = fingerprint_sessions([["a.example.com", "b.example.com"]])
    test_same_domain_different_session = fingerprint_sessions([["c.example.com", "d.example.com"]])
    test_same_session = fingerprint_sessions([["b.example.com", "a.example.com"]])

    assert overlap_counts(train, test_same_domain_different_session)["domains"] == 1
    assert overlap_counts(train, test_same_session)["sessions"] == 1
    assert overlap_counts(train, test_same_session)["names"] == 2


def test_merge_and_disjoint_check():
    left = fingerprint_sessions([["a.example.com"]])
    right = fingerprint_sessions([["b.other.net"]])
    merged = merge_fingerprints(left, right)

    assert len(merged["domains"]) == 2
    assert require_disjoint(left, right, "train", "test") == {"names": 0, "domains": 0, "sessions": 0}


def test_session_mode_allows_shared_registered_domain_but_blocks_name_or_session_reuse():
    left = fingerprint_sessions([["a.tunnel.example.com"]], ["tunnel.example.com"])
    right = fingerprint_sessions([["b.tunnel.example.com"]], ["tunnel.example.com"])

    assert require_disjoint(left, right, "train", "test", mode="session")["domains"] > 0
    with pytest.raises(ValueError, match="domains=2"):
        require_disjoint(left, right, "train", "test", mode="strict-domain")

    same_name = fingerprint_sessions([["a.tunnel.example.com"]], ["tunnel.example.com"])
    with pytest.raises(ValueError, match="names=1"):
        require_disjoint(left, same_name, "train", "test", mode="session")


def test_capture_content_is_rejected_in_every_split_mode():
    for mode in ("strict-domain", "session"):
        with pytest.raises(ValueError, match="reuse 1 capture"):
            require_capture_disjoint({"same-pcap-hash"}, {"same-pcap-hash"}, "train", "test")


def test_unknown_split_mode_is_rejected():
    with pytest.raises(ValueError, match="Split mode"):
        require_disjoint({}, {}, "train", "test", mode="anything")
