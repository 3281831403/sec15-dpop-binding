"""Public acceptance tests for DPoP proof binding."""

from __future__ import annotations

import hashlib

import pytest

from dpopbind import (
    STAGES,
    bind_token,
    check_replay,
    compile_policy,
    grant,
    parse_key,
    profile,
    run_dpop,
    verify_proof,
)

AUD = "https://as.example"
X256 = "a" * 43
Y256 = "b" * 43
JTI = "jti-abcdefgh"


def jkt(alg, crv, x, y):
    return hashlib.sha256("\n".join([alg, crv, x, y]).encode("ascii")).hexdigest()[:32]


def policy(**over):
    raw = {
        "algs": ["ES256"],
        "max_age": 120,
        "skew": 5,
        "audience": AUD,
        "scopes": ["read:orders", "write:orders"],
        "require_nonce": False,
    }
    raw.update(over)
    return {"policy": raw}


def proof(**over):
    header = {
        "alg": "ES256",
        "typ": "dpop+jwt",
        "jwk": {"kty": "EC", "crv": "P-256", "x": X256, "y": Y256},
    }
    payload = {"htm": "POST", "htu": AUD + "/token", "iat": 1000, "jti": JTI}
    for key, value in over.items():
        if key == "alg":
            header["alg"] = value
        elif key == "crv":
            header["jwk"]["crv"] = value
        elif key in ("x", "y"):
            header["jwk"][key] = value
        else:
            payload[key] = value
    return {"header": header, "payload": payload}


def parsed(**over):
    return compile_policy(policy(**over))


def keyed(**over):
    return parse_key(parsed(), proof(**over))


def proved(**over):
    return verify_proof(keyed(), proof(**over), 1000)


def admitted(**over):
    return check_replay(proved(), [])


def token(**over):
    raw = {
        "cnf": {"jkt": jkt("ES256", "P-256", X256, Y256)},
        "scope": ["read:orders"],
    }
    raw.update(over)
    return raw


def test_policy_limits_are_enforced():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["max_age"] == [30, 300]
    assert front["scopes"] == [1, 4]
    assert compile_policy(policy())["state"] == "parsed"
    assert compile_policy(policy(max_age=300))["max_age"] == 300
    assert compile_policy(policy(max_age=30))["max_age"] == 30
    with pytest.raises(ValueError):
        compile_policy(policy(max_age=301))


def test_key_stage_binds_curve_to_coordinate_width():
    wide = proof(alg="ES384", crv="P-384", x="c" * 64, y="d" * 64)
    keyed_state = parse_key(parsed(algs=["ES256", "ES384"]), wide)
    assert keyed_state["state"] == "keyed"
    assert keyed_state["curve"] == "P-384"
    assert keyed_state["jkt"] == jkt("ES384", "P-384", "c" * 64, "d" * 64)


def test_proof_envelope_accepts_tolerated_clock_lead():
    valid = verify_proof(keyed(), proof(iat=1003), 1000)
    assert valid["state"] == "proved" and valid["stage"] == "proof"
    assert valid["stages"] == ["parse", "key", "proof"]

    stale = verify_proof(keyed(), proof(iat=700), 1000)
    assert stale["state"] == "skipped" and stale["reason"] == "age"


def test_replay_history_is_scanned_not_peeked():
    state = check_replay(proved(), [JTI, "otherjti12"])
    assert state["state"] == "skipped" and state["reason"] == "jti"
    tail = check_replay(proved(), ["otherjti12", JTI])
    assert tail["state"] == "skipped" and tail["reason"] == "jti"

    fresh = check_replay(proved(), ["otherjti12", "anotherjti1"])
    assert fresh["state"] == "admitted" and fresh["stage"] == "replay"


def test_grant_never_escalates_token_scope():
    bound = bind_token(admitted(), token())
    assert bound["state"] == "bound" and bound["granted"] == ["read:orders"]

    one = grant(bound, ["read:orders"])
    assert one["state"] == "issued" and one["stages"] == list(STAGES)
    assert one["access_token"].startswith("at_") and len(one["access_token"]) == 27

    two = grant(bound, ["read:orders", "write:orders"])
    assert two["state"] == "skipped" and two["reason"] == "token"