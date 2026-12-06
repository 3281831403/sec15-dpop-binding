"""DPoP proof binding for a token endpoint.

Ordered stages: policy parse, JWK parse, proof envelope, replay and nonce
admission, cnf binding, scope grant.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid dpop binding"
STAGES = ("parse", "key", "proof", "replay", "bind", "grant")
ALGS = ("ES256", "ES384")
CURVES = {"ES256": "P-256", "ES384": "P-384"}
COORD_LEN = {"P-256": 43, "P-384": 64}
MIN_AGE = 30
MAX_AGE = 300
MAX_SKEW = 5
MAX_SCOPES = 4
MAX_HISTORY = 64
JTI_MIN = 8
JTI_MAX = 48
ORIGIN = re.compile(r"^https://[a-z0-9][a-z0-9.-]*[a-z0-9]$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
SCOPE = re.compile(r"^[a-z][a-z0-9:._-]{2,31}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report vocabulary, envelopes and scope budgets."""
    return {
        "stages": list(STAGES),
        "algs": list(ALGS),
        "max_age": [MIN_AGE, MAX_AGE],
        "skew": [0, MAX_SKEW],
        "scopes": [1, MAX_SCOPES],
    }


def compile_policy(document):
    """Validate the token endpoint policy document."""
    if not isinstance(document, dict) or set(document) != {"policy"}:
        _fail()
    raw = _exact(
        document["policy"],
        ("algs", "max_age", "skew", "audience", "scopes", "require_nonce"),
    )
    algs = []
    for item in _items(raw["algs"], 1, len(ALGS)):
        if item not in ALGS or item in algs:
            _fail()
        algs.append(item)
    age = _int(raw["max_age"], MIN_AGE, MAX_AGE)
    skew = _int(raw["skew"], 0, MAX_SKEW)
    audience = _text(raw["audience"], 64)
    if ORIGIN.match(audience) is None:
        _fail()
    scopes = []
    for item in _items(raw["scopes"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None or text in scopes:
            _fail()
        scopes.append(text)
    if not isinstance(raw["require_nonce"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "algs": algs,
        "max_age": age,
        "skew": skew,
        "audience": audience,
        "scopes": scopes,
        "require_nonce": raw["require_nonce"],
    }


def parse_key(parsed, proof):
    """Parse the embedded JWK and derive the confirmation thumbprint."""
    if parsed.get("state") != "parsed":
        return parsed
    _object(proof, ("header", "payload"))
    head = _object(proof["header"], ("alg", "jwk", "typ"))
    alg = head["alg"]
    if alg not in parsed["algs"]:
        return _skip("key", "curve")
    if head["typ"] != "dpop+jwt":
        _fail()
    jwk = _exact(head["jwk"], ("kty", "crv", "x", "y"))
    if jwk["kty"] != "EC":
        _fail()
    if jwk["crv"] != CURVES[alg]:
        return _skip("key", "curve")
    width = COORD_LEN[jwk["crv"]]
    for name in ("x", "y"):
        coord = jwk[name]
        if not isinstance(coord, str) or len(coord) != width:
            _fail()
        if B64.match(coord) is None:
            _fail()
    material = "\n".join([alg, jwk["crv"], jwk["x"], jwk["y"]])
    jkt = hashlib.sha256(material.encode("ascii")).hexdigest()[:32]
    state = dict(parsed)
    state.update(
        {
            "state": "keyed",
            "stage": "key",
            "stages": list(STAGES[:2]),
            "alg": alg,
            "curve": jwk["crv"],
            "jkt": jkt,
        }
    )
    return state


def verify_proof(keyed, proof, now):
    """Check method, target URI, issue time and replay identifier syntax."""
    if keyed.get("state") != "keyed":
        return keyed
    payload = _object(
        proof["payload"], ("htm", "htu", "iat", "jti"), ("nonce", "ath")
    )
    if payload["htm"] != "POST":
        _fail()
    endpoint = keyed["audience"] + "/token"
    if payload["htu"] != endpoint:
        return _skip("proof", "endpoint")
    iat = _int(payload["iat"], 0, 10 ** 9)
    stamp = _int(now, 0, 10 ** 9)
    age = stamp - iat
    if age > keyed["max_age"] or age < -keyed["skew"]:
        return _skip("proof", "age")
    jti = _text(payload["jti"], JTI_MAX, JTI_MIN)
    if B64.match(jti) is None:
        _fail()
    nonce = payload.get("nonce")
    if nonce is not None and not isinstance(nonce, str):
        _fail()
    state = dict(keyed)
    state.update(
        {
            "state": "proved",
            "stage": "proof",
            "stages": list(STAGES[:3]),
            "htu": payload["htu"],
            "iat": iat,
            "now": stamp,
            "jti": jti,
            "nonce": nonce,
        }
    )
    return state


def check_replay(proved, history):
    """Refuse a proof identifier that already appears in the recorded history."""
    if proved.get("state") != "proved":
        return proved
    entries = _items(history, 0, MAX_HISTORY)
    seen = []
    for item in entries:
        seen.append(_text(item, JTI_MAX, JTI_MIN))
    if proved["jti"] in seen:
        return _skip("replay", "jti")
    nonce = proved["nonce"]
    if nonce is None:
        if proved["require_nonce"]:
            return _skip("replay", "nonce")
    else:
        _text(nonce, JTI_MAX, JTI_MIN)
        if B64.match(nonce) is None:
            _fail()
    state = dict(proved)
    state.update(
        {
            "state": "admitted",
            "stage": "replay",
            "stages": list(STAGES[:4]),
            "seen": seen,
        }
    )
    return state


def bind_token(admitted, token):
    """Bind the presented access token to the proof key via cnf.jkt."""
    if admitted.get("state") != "admitted":
        return admitted
    claims = _object(token, ("cnf", "scope"))
    cnf = _exact(claims["cnf"], ("jkt",))
    thumb = cnf["jkt"]
    if not isinstance(thumb, str) or thumb != admitted["jkt"]:
        return _skip("bind", "thumbprint")
    scopes = []
    for item in _items(claims["scope"], 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None:
            _fail()
        if text in scopes:
            _fail()
        scopes.append(text)
    state = dict(admitted)
    state.update(
        {
            "state": "bound",
            "stage": "bind",
            "stages": list(STAGES[:5]),
            "granted": scopes,
        }
    )
    return state


def grant(bound, requested):
    """Issue an access token whose scopes never exceed policy or token grant."""
    if bound.get("state") != "bound":
        return bound
    asked = []
    for item in _items(requested, 1, MAX_SCOPES):
        text = _text(item, 32)
        if SCOPE.match(text) is None:
            _fail()
        if text not in bound["scopes"]:
            return _skip("grant", "policy")
        asked.append(text)
    if any(item not in bound["granted"] for item in asked):
        return _skip("grant", "token")
    digest = hashlib.sha256(
        "{}:{}:{}".format(bound["jkt"], bound["jti"], ",".join(asked)).encode("ascii")
    ).hexdigest()[:24]
    return {
        "state": "issued",
        "stage": "grant",
        "stages": list(STAGES),
        "allowed": True,
        "access_token": "at_" + digest,
        "scopes": asked,
        "expires_at": bound["now"] + bound["max_age"],
        "cht": bound["jkt"],
    }


def run_dpop(document, proof, token, history, requested, now):
    """Drive parse, key, proof, replay, bind and grant in order."""
    try:
        parsed = compile_policy(document)
        parsed["now"] = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        keyed = parse_key(parsed, proof)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("key", "malformed_key")
    if keyed["state"] != "keyed":
        return keyed
    try:
        proved = verify_proof(keyed, proof, parsed["now"])
    except (ValueError, TypeError, KeyError):
        return _rejected("proof", "malformed_proof")
    if proved["state"] != "proved":
        return proved
    try:
        admitted = check_replay(proved, history)
    except (ValueError, TypeError):
        return _rejected("replay", "malformed_history")
    if admitted["state"] != "admitted":
        return admitted
    try:
        bound = bind_token(admitted, token)
    except (ValueError, TypeError, KeyError):
        return _rejected("bind", "malformed_token")
    if bound["state"] != "bound":
        return bound
    try:
        return grant(bound, requested)
    except (ValueError, TypeError):
        return _rejected("grant", "malformed_request")