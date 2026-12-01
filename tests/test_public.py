"""Public smoke tests for zero round trip early data."""

from __future__ import annotations

import pytest

from zerttreplay import (
    decode_ticket,
    default_policy,
    make_ticket,
    open_early_data_session,
    replay_state,
    ticket_tag,
)

SECRET = b"server ticket key"
TICKET_ID = bytes(range(16))
ALPN = b"h3"


def ticket(issued=1000, lifetime=3600, alpn=ALPN, limit=8000, identifier=TICKET_ID, secret=SECRET):
    return make_ticket(secret, identifier, issued, lifetime, alpn, limit)


def policy(now=1100, max_skew=10, allow=True, max_early_data=16384):
    return default_policy(now=now, max_skew=max_skew, allow_early_data=allow, max_early_data=max_early_data)


def test_ticket_framing_round_trips() -> None:
    raw = ticket()
    parsed = decode_ticket(raw)
    assert parsed["id"] == TICKET_ID
    assert parsed["issued"] == 1000
    assert parsed["lifetime"] == 3600
    assert parsed["alpn"] == b"h3"
    assert parsed["max_early_data"] == 8000
    assert parsed["tag"] == ticket_tag(parsed["body"], SECRET)
    for bad in (raw + b"\x00", raw[:-1], b""):
        with pytest.raises(ValueError):
            decode_ticket(bad)
    with pytest.raises(ValueError):
        make_ticket(SECRET, b"\x00" * 15, 1000, 3600, b"h3", 10)


def test_valid_offer_settles_once() -> None:
    store = replay_state()
    raw = ticket()
    result = open_early_data_session(raw, {"alpn": "h3", "age": 100, "size": 4000}, SECRET, store, policy())
    assert result["valid"] is True
    assert result["stage"] == "settle"
    assert result["spent"] is True
    assert result["ticket_id"] == TICKET_ID
    assert result["stages"] == [
        "parse",
        "tag",
        "lifetime",
        "age",
        "binding",
        "replay",
        "policy",
        "settle",
    ]
    again = open_early_data_session(raw, {"alpn": "h3", "age": 100, "size": 4000}, SECRET, store, policy())
    assert again["valid"] is False
    assert again["stage"] == "replay"
    assert again["reason"] == "replayed_ticket"
    assert len(store["spent"]) == 1


def test_expiry_and_age_skew() -> None:
    raw = ticket()
    expired = open_early_data_session(
        raw, {"alpn": "h3", "age": 4000, "size": 1}, SECRET, replay_state(), policy(now=4700)
    )
    assert expired["valid"] is False
    assert expired["stage"] == "lifetime"
    assert expired["reason"] == "expired_ticket"
    skewed = open_early_data_session(
        raw, {"alpn": "h3", "age": 200, "size": 1}, SECRET, replay_state(), policy()
    )
    assert skewed["valid"] is False
    assert skewed["stage"] == "age"
    assert skewed["reason"] == "age_skew"


def test_binding_policy_and_size() -> None:
    raw = ticket()
    wrong_alpn = open_early_data_session(
        raw, {"alpn": "h2", "age": 100, "size": 1}, SECRET, replay_state(), policy()
    )
    assert wrong_alpn["stage"] == "binding"
    assert wrong_alpn["reason"] == "alpn_mismatch"
    disabled = open_early_data_session(
        raw, {"alpn": "h3", "age": 100, "size": 1}, SECRET, replay_state(), policy(allow=False)
    )
    assert disabled["stage"] == "policy"
    assert disabled["reason"] == "early_data_disabled"
    too_big = open_early_data_session(
        raw, {"alpn": "h3", "age": 100, "size": 8001}, SECRET, replay_state(), policy()
    )
    assert too_big["stage"] == "policy"
    assert too_big["reason"] == "too_much_early_data"
    ok = open_early_data_session(
        raw, {"alpn": "h3", "age": 100, "size": 8000}, SECRET, replay_state(), policy()
    )
    assert ok["valid"] is True


def test_tag_is_keyed_and_covers_every_byte() -> None:
    raw = ticket()
    assert open_early_data_session(
        raw, {"alpn": "h3", "age": 100, "size": 1}, SECRET, replay_state(), policy()
    )["valid"] is True
    wrong_key = open_early_data_session(
        raw, {"alpn": "h3", "age": 100, "size": 1}, b"other key", replay_state(), policy()
    )
    assert wrong_key["valid"] is False
    assert wrong_key["stage"] == "tag"
    assert wrong_key["reason"] == "bad_tag"
    for offset in (0, 8, 15):
        broken = bytearray(raw)
        broken[len(raw) - 16 + offset] ^= 0x01
        result = open_early_data_session(
            bytes(broken), {"alpn": "h3", "age": 100, "size": 1}, SECRET, replay_state(), policy()
        )
        assert result["valid"] is False
        assert result["stage"] == "tag"
    assert wrong_key["spent"] is False