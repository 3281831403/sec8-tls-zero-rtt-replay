"""TLS 1.3 zero round trip early data acceptance.

A session ticket is the sixteen byte identifier, the eight byte issue time, the
four byte lifetime, a length prefixed ALPN protocol, the four byte early data
limit and a sixteen byte tag over everything before it.  Accepting early data
walks parse, tag, lifetime, age, binding, replay, policy and settle in that
order, and the first failing stage decides the result:

* parse     - the wire length must be exactly ``49 + alpn_len`` bytes;
* tag       - the full sixteen byte tag must verify under the server key over
              every byte preceding the tag (whole-segment comparison);
* lifetime  - ``now <= issued + lifetime`` (equality is still valid);
* age       - ``abs(client_age - (now - issued)) <= max_skew`` (equality ok);
* binding   - the offered ALPN must equal the ticket ALPN byte for byte;
* replay    - the ticket id must not already be in the replay table;
* policy    - early data must be explicitly enabled and the offered size must
              not exceed ``min(policy_limit, ticket_limit)`` (equality ok);
* settle    - the ticket id is written to the replay table only here.

Every rejection leaves the replay table untouched and reports ``spent=False``.
The whole flow is deterministic: the same inputs always produce the same
result apart from the one-time replay state transition on success.
"""

from __future__ import annotations

import hashlib
import hmac

TICKET_ID_LEN = 16
ISSUED_LEN = 8
LIFETIME_LEN = 4
ALPN_LEN_FIELD = 1
EARLY_LIMIT_LEN = 4
TAG_LEN = 16
ERROR = "invalid zero rtt ticket"

# Canonical stage order; the reported ``stages`` list is the prefix through
# the stage at which acceptance stopped (all eight on success).
STAGES = (
    "parse",
    "tag",
    "lifetime",
    "age",
    "binding",
    "replay",
    "policy",
    "settle",
)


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
        + int(issued).to_bytes(ISSUED_LEN, "big")
        + int(lifetime).to_bytes(LIFETIME_LEN, "big")
        + bytes([len(proto)])
        + proto
        + int(max_early_data).to_bytes(EARLY_LIMIT_LEN, "big")
    )
    return body + ticket_tag(body, secret)


def decode_ticket(ticket):
    """Split a ticket into its fields, refusing a length that does not match.

    The on-wire layout is fixed apart from the length-prefixed protocol name,
    so the total length must be exactly
    ``16 + 8 + 4 + 1 + alpn_len + 4 + 16``; one byte more or less is a
    format error and raises ``ValueError``.
    """
    data = bytes(ticket)
    # Need at least the fixed header through the one-byte ALPN length field.
    if len(data) < TICKET_ID_LEN + ISSUED_LEN + LIFETIME_LEN + ALPN_LEN_FIELD:
        raise ValueError(ERROR)

    identifier = data[:TICKET_ID_LEN]
    issued = int.from_bytes(data[TICKET_ID_LEN : TICKET_ID_LEN + ISSUED_LEN], "big")
    lifetime_start = TICKET_ID_LEN + ISSUED_LEN
    lifetime = int.from_bytes(data[lifetime_start : lifetime_start + LIFETIME_LEN], "big")
    alpn_len_offset = lifetime_start + LIFETIME_LEN
    alpn_len = data[alpn_len_offset]

    expected_len = (
        TICKET_ID_LEN
        + ISSUED_LEN
        + LIFETIME_LEN
        + ALPN_LEN_FIELD
        + alpn_len
        + EARLY_LIMIT_LEN
        + TAG_LEN
    )
    if len(data) != expected_len:
        raise ValueError(ERROR)

    pos = alpn_len_offset + ALPN_LEN_FIELD
    alpn = data[pos : pos + alpn_len]
    pos += alpn_len

    max_early_data = int.from_bytes(data[pos : pos + EARLY_LIMIT_LEN], "big")
    pos += EARLY_LIMIT_LEN

    tag = data[pos : pos + TAG_LEN]
    # ``body`` is exactly every byte preceding the tag and is what the tag
    # covers.
    body = data[:pos]

    return {
        "id": identifier,
        "issued": issued,
        "lifetime": lifetime,
        "alpn": alpn,
        "max_early_data": max_early_data,
        "tag": tag,
        "body": body,
    }


def _offer_alpn(value):
    """Normalize the client's declared ALPN to the raw wire bytes."""
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return str(value).encode("utf-8")


def _reject(result, stage, reason):
    """Record a first-failure rejection and return the result."""
    result["valid"] = False
    result["stage"] = stage
    result["reason"] = reason
    result["spent"] = False
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return result


def open_early_data_session(ticket, offer, secret, replay, policy=None):
    """Check an early data offer against a ticket and spend it on success.

    Stages run in the canonical order; the first failure wins.  The replay
    table is mutated only at settle, so every rejection is effectively a
    rollback and reports ``spent is False``.
    """
    policy = default_policy() if policy is None else policy
    result = {
        "valid": False,
        "stage": STAGES[0],
        "reason": "",
        "ticket_id": None,
        "alpn": None,
        "spent": False,
        "stages": [STAGES[0]],
    }

    # 1. parse ----------------------------------------------------------------
    try:
        decoded = decode_ticket(ticket)
    except (ValueError, TypeError):
        result["reason"] = "malformed_ticket"
        return result

    result["ticket_id"] = decoded["id"]
    result["alpn"] = decoded["alpn"]

    now = int(policy["now"])
    max_skew = int(policy["max_skew"])

    # 2. tag: keyed over the whole pre-tag body, compared in full -------------
    expected_tag = ticket_tag(decoded["body"], secret)
    if not hmac.compare_digest(expected_tag, decoded["tag"]):
        return _reject(result, "tag", "bad_tag")

    # 3. lifetime: expiry is issued + lifetime; the instant itself is valid ----
    expires_at = int(decoded["issued"]) + int(decoded["lifetime"])
    if now > expires_at:
        return _reject(result, "lifetime", "expired_ticket")

    # 4. age: declared age vs real age, tolerance inclusive -------------------
    declared_age = int(offer.get("age", 0))
    actual_age = now - int(decoded["issued"])
    if abs(declared_age - actual_age) > max_skew:
        return _reject(result, "age", "age_skew")

    # 5. binding: ALPN must match byte for byte (case/whitespace significant) -
    offered_alpn = _offer_alpn(offer.get("alpn", b""))
    if offered_alpn != decoded["alpn"]:
        return _reject(result, "binding", "alpn_mismatch")

    # 6. replay: a spent id is rejected here, before any policy decision -------
    if decoded["id"] in replay["spent"]:
        return _reject(result, "replay", "replayed_ticket")

    # 7. policy: explicit opt-in and size inside the tighter of both limits ----
    if not bool(policy["allow_early_data"]):
        return _reject(result, "policy", "early_data_disabled")

    ticket_limit = int(decoded["max_early_data"])
    policy_limit = int(policy["max_early_data"])
    size_limit = min(policy_limit, ticket_limit)
    offered_size = int(offer.get("size", 0))
    if offered_size > size_limit:
        return _reject(result, "policy", "too_much_early_data")

    # 8. settle: acceptance succeeds -- only now is the id recorded spent ----
    replay["spent"][decoded["id"]] = now
    result["valid"] = True
    result["stage"] = "settle"
    result["reason"] = ""
    result["spent"] = True
    result["stages"] = list(STAGES)
    return result
