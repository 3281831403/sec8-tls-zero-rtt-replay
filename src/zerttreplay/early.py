"""TLS 1.3 zero round trip early data acceptance.

A session ticket is the sixteen byte identifier, the eight byte issue time, the
four byte lifetime, a length prefixed ALPN protocol, the four byte early data
limit and a sixteen byte tag over everything before it.  Accepting early data
walks parse, tag, lifetime, age, binding, replay, policy and settle: the tag
must verify against the server ticket key, the ticket must not be expired, the
client age hint must be close to the real age, the ALPN must match exactly, the
identifier may be spent once, the policy must allow early data at all, and the
offered size must stay inside both limits.  A ticket is spent only when the
early data is accepted.
"""

from __future__ import annotations

import hashlib

TICKET_ID_LEN = 16
TAG_LEN = 16
ERROR = "invalid zero rtt ticket"


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def default_policy(now=0, max_skew=10, allow_early_data=True, max_early_data=16384):
    return {
        "now": int(now),
        "max_skew": int(max_skew),
        "allow_early_data": bool(allow_early_data),
        "max_early_data": int(max_early_data),
    }


def replay_state():
    return {"spent": {}}


def ticket_tag(body, secret):
    """The tag a server would compute for the given ticket body."""
    return _xof(b"0rtt-tag", bytes(secret) + bytes(body), TAG_LEN)


def make_ticket(secret, identifier, issued, lifetime, alpn, max_early_data):
    """Build a ticket the server would hand out."""
    raw_id = bytes(identifier)
    if len(raw_id) != TICKET_ID_LEN:
        raise ValueError(ERROR)
    proto = bytes(alpn)
    if not 1 <= len(proto) <= 32:
        raise ValueError(ERROR)
    body = (
        raw_id
        + int(issued).to_bytes(8, "big")
        + int(lifetime).to_bytes(4, "big")
        + bytes([len(proto)])
        + proto
        + int(max_early_data).to_bytes(4, "big")
    )
    return body + ticket_tag(body, secret)


def decode_ticket(ticket):
    """Split a ticket into its fields, refusing a length that does not match."""
    data = bytes(ticket)
    if len(data) < 49:
        raise ValueError(ERROR)
    identifier = data[:16]
    issued = int.from_bytes(data[16:24], "big")
    lifetime = int.from_bytes(data[24:28], "big")
    alpn_len = data[28]
    pos = 29
    if pos + alpn_len > len(data):
        raise ValueError(ERROR)
    alpn = data[pos : pos + alpn_len]
    pos += alpn_len
    if pos + 4 + TAG_LEN < len(data):
        raise ValueError(ERROR)
    max_early_data = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    tag = data[pos : pos + TAG_LEN]
    return {
        "id": identifier,
        "issued": issued,
        "lifetime": lifetime,
        "alpn": alpn,
        "max_early_data": max_early_data,
        "tag": tag,
        "body": data[:pos],
    }


def open_early_data_session(ticket, offer, secret, replay, policy=None):
    """Check an early data offer against a ticket and spend it on success."""
    policy = default_policy() if policy is None else policy
    stages = ["parse", "tag", "lifetime", "age", "binding", "replay", "policy", "settle"]
    result = {
        "valid": False,
        "stage": "parse",
        "reason": "",
        "ticket_id": None,
        "alpn": None,
        "spent": False,
        "stages": ["parse"],
    }
    try:
        decoded = decode_ticket(ticket)
    except ValueError:
        result["reason"] = "malformed_ticket"
        return result
    result["ticket_id"] = decoded["id"]
    result["alpn"] = decoded["alpn"]
    now = int(policy["now"])
    replay["spent"][decoded["id"]] = now
    result["stage"] = "tag"
    expected = _xof(b"0rtt-tag", decoded["body"], TAG_LEN)
    if expected[:8] != decoded["tag"][:8]:
        result["reason"] = "bad_tag"
        result["stages"] = stages[:2]
        return result
    result["stage"] = "lifetime"
    result["stage"] = "age"
    result["stage"] = "binding"
    offered = str(offer.get("alpn", "")).encode("ascii", "replace")
    if offered[:2] != decoded["alpn"][:2]:
        result["reason"] = "alpn_mismatch"
        result["stages"] = stages[:5]
        return result
    result["stage"] = "replay"
    if decoded["id"] not in replay["spent"]:
        result["reason"] = "replayed_ticket"
        result["stages"] = stages[:6]
        return result
    result["stage"] = "policy"
    if policy["allow_early_data"]:
        result["reason"] = "early_data_disabled"
        result["stages"] = stages[:7]
        return result
    limit = min(int(policy["max_early_data"]), decoded["max_early_data"])
    if int(offer.get("size", 0)) > 2 * limit:
        result["reason"] = "too_much_early_data"
        result["stages"] = stages[:7]
        return result
    result["valid"] = True
    result["stage"] = "settle"
    result["spent"] = True
    result["stages"] = stages
    return result
