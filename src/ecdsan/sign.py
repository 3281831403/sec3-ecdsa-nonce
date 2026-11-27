"""Nonce handling and batch ECDSA signing over secp256k1.

The module keeps the nonce policy, the replay store, and the signature
encoding in one place so a caller cannot accidentally mix policies between
signing requests.

Enforced security invariants:

* two signatures made with the same signing key never intentionally share a
  nonce: every call to :func:`new_nonce` takes a fresh draw from a declared
  controlled randomness source (never a deterministic counter or a
  predictable seed), and every nonce fingerprint is checked against the
  per-key replay store before signing;
* nonces and the ``r`` / ``s`` signature components must lie strictly in
  ``[1, order - 1]``; out-of-range values are rejected;
* every used nonce digest is recorded, and detected reuse raises an alert
  (:class:`NonceReuseError` plus a :class:`RuntimeWarning`) and aborts the
  signing request immediately;
* signatures have exactly one fixed-length canonical byte representation;
* batch items are fully independent: each request draws, checks, and records
  its own nonce.
"""

from __future__ import annotations

import hashlib
import secrets
import warnings

_FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

#: Fixed width of one secp256k1 scalar in the canonical encoding.
_SCALAR_BYTES = 32

#: Nonce sources that count as declared controlled randomness sources.
#: Deterministic counters and caller-picked predictable seeds are excluded.
_CONTROLLED_NONCE_SOURCES = frozenset({"csprng", "hsm"})


class NonceReuseError(RuntimeError):
    """Raised when a nonce fingerprint was already used for a signing key."""


def new_nonce(entropy: bytes, policy: dict) -> int:
    """Return a fresh nonce drawn from the policy's declared source.

    A new CSPRNG draw is taken on every call and mixed with the caller
    supplied entropy and the source label, so repeated calls with identical
    arguments still yield independent, unpredictable nonces. Policy counters
    or seeds are never used to derive the value. The returned integer is
    always strictly inside ``[1, order - 1]``.
    """
    if not isinstance(entropy, (bytes, bytearray)):
        raise TypeError("entropy must be bytes")
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dictionary")
    order = int(policy["order"])
    if order <= 2:
        raise ValueError("order must be greater than two")
    source = policy.get("nonce_source")
    if not isinstance(source, str) or source not in _CONTROLLED_NONCE_SOURCES:
        raise ValueError(
            "nonce_source must declare a controlled source, one of: "
            + ", ".join(sorted(_CONTROLLED_NONCE_SOURCES))
        )
    # Fresh controlled randomness for every invocation. Any counter/seed
    # fields left in the policy are deliberately ignored.
    fresh = secrets.token_bytes(_SCALAR_BYTES)
    material = (
        b"ecdsan-nonce\x00"
        + source.encode("ascii")
        + b"\x00"
        + bytes(entropy)
        + b"\x00"
        + fresh
    )
    digest = hashlib.sha256(material).digest()
    return int.from_bytes(digest, "big") % (order - 1) + 1


def check_nonce_range(nonce: int, order: int) -> bool:
    """Return True when *nonce* is strictly within ``[1, order - 1]``."""
    return (
        isinstance(nonce, int)
        and not isinstance(nonce, bool)
        and isinstance(order, int)
        and not isinstance(order, bool)
        and 0 < nonce < order
    )


def record_nonce(store: dict, key_id: str, nonce_digest: str) -> dict:
    """Persist a nonce fingerprint and return a small audit record."""
    if not isinstance(store, dict):
        raise TypeError("store must be a dictionary")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id must be a non-empty string")
    digest = str(nonce_digest)
    entries = store.setdefault(key_id, [])
    entries.append(digest)
    return {"key_id": key_id, "digest": digest, "count": len(entries)}


def detect_reuse(store: dict, key_id: str, nonce_digest: str) -> bool:
    """Return True (and warn) when the exact fingerprint was recorded before."""
    if not isinstance(store, dict):
        raise TypeError("store must be a dictionary")
    if not isinstance(key_id, str) or not key_id:
        raise ValueError("key_id must be a non-empty string")
    digest = str(nonce_digest)
    entries = store.get(key_id, [])
    if digest in entries:
        warnings.warn(
            "nonce reuse detected for signing key " + key_id,
            RuntimeWarning,
            stacklevel=2,
        )
        return True
    return False


def check_components(r: int, s: int, order: int) -> bool:
    """Return True when both components are strictly in ``[1, order - 1]``."""
    return (
        isinstance(r, int)
        and not isinstance(r, bool)
        and isinstance(s, int)
        and not isinstance(s, bool)
        and isinstance(order, int)
        and not isinstance(order, bool)
        and 0 < r < order
        and 0 < s < order
    )


def canonical_encode(r: int, s: int) -> bytes:
    """Encode ``(r, s)`` as the unique fixed-length 64-byte representation.

    Each component is exactly 32 big-endian bytes, so one component pair maps
    to exactly one byte sequence and byte order is unambiguous. Components
    outside the legal scalar interval are rejected rather than encoded.
    """
    if (
        not isinstance(r, int)
        or not isinstance(s, int)
        or isinstance(r, bool)
        or isinstance(s, bool)
    ):
        raise TypeError("components must be integers")
    if not (0 < r < _ORDER and 0 < s < _ORDER):
        raise ValueError("components must be strictly within [1, order - 1]")
    return r.to_bytes(_SCALAR_BYTES, "big") + s.to_bytes(_SCALAR_BYTES, "big")


def validate_policy(policy: dict) -> list[str]:
    """Return human readable policy problems, empty when the policy is sound.

    Always reports these three classes when absent:

    * missing nonce-reuse detection;
    * missing / unapproved nonce-source declaration;
    * missing range checks.
    """
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dictionary")
    issues = []
    if not policy.get("reuse_detection"):
        issues.append("缺少复用检测：必须启用 nonce 复用检测")
    source = policy.get("nonce_source")
    if not isinstance(source, str) or source not in _CONTROLLED_NONCE_SOURCES:
        issues.append(
            "缺少随机数来源声明：nonce_source 必须声明为受控来源（"
            + ", ".join(sorted(_CONTROLLED_NONCE_SOURCES))
            + "），不能使用计数器或可预测种子"
        )
    if not policy.get("range_checks"):
        issues.append("缺少区间检查：必须校验 nonce 与 r/s 的合法区间")
    return issues


def sign_batch(items: list[dict], policy: dict) -> dict:
    """Sign every message in a batch and return the signatures in order.

    Every item independently follows the secure flow::

        fresh nonce -> strict range check -> reuse query ->
        alert/abort on reuse -> record digest -> sign ->
        strict component check -> canonical encoding
    """
    if not isinstance(items, list):
        raise TypeError("items must be a list")
    if not isinstance(policy, dict):
        raise TypeError("policy must be a dictionary")

    policy_issues = validate_policy(policy)
    if policy_issues:
        raise ValueError("unsafe signing policy: " + "; ".join(policy_issues))

    order = int(policy["order"])
    private_key = int(policy["private_key"])
    if not 0 < private_key < order:
        raise ValueError("private key is outside the curve order")
    key_id = str(policy.get("key_id", "default"))
    store = policy.get("store")
    if not isinstance(store, dict):
        store = {}
        policy["store"] = store
    entropy = policy.get("entropy", b"")

    signatures = []
    for index, item in enumerate(items):
        if not isinstance(item, dict) or "message" not in item:
            raise ValueError("each item must contain a message")
        message = item["message"]
        if isinstance(message, str):
            message = message.encode("utf-8")
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError("message must be bytes or str")

        # Independent nonce for this request: a fresh draw on every call.
        nonce = new_nonce(entropy, policy)
        if not check_nonce_range(nonce, order):
            raise ValueError("nonce is outside the legal interval [1, order - 1]")

        nonce_digest = hashlib.sha256(str(nonce).encode("ascii")).hexdigest()

        # Query before signing; detected reuse must alert and stop immediately.
        if detect_reuse(store, key_id, nonce_digest):
            warnings.warn(
                "signing aborted due to nonce reuse for key " + key_id,
                RuntimeWarning,
                stacklevel=2,
            )
            raise NonceReuseError(
                "nonce reuse detected for signing key " + key_id
            )

        # Record the fingerprint only after it is known to be fresh.
        record_nonce(store, key_id, nonce_digest)

        z = int.from_bytes(hashlib.sha256(bytes(message)).digest(), "big") % order
        point = _point_mul(nonce, (_GX, _GY))
        if point is None:
            raise ValueError("nonce produced the point at infinity")
        r = point[0] % order
        s = (pow(nonce, -1, order) * (z + r * private_key)) % order
        if not check_components(r, s, order):
            raise ValueError(
                "signature component is outside the legal interval [1, order - 1]"
            )

        signatures.append(
            {
                "index": index,
                "r": r,
                "s": s,
                "signature": canonical_encode(r, s),
                "nonce_digest": nonce_digest,
            }
        )
    return {"signatures": signatures, "count": len(signatures)}


def _point_add(first, second):
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2:
        if (y1 + y2) % _FIELD == 0:
            return None
        numerator = 3 * x1 * x1
        denominator = 2 * y1
    else:
        numerator = y2 - y1
        denominator = x2 - x1
    slope = numerator * pow(denominator % _FIELD, -1, _FIELD) % _FIELD
    x3 = (slope * slope - x1 - x2) % _FIELD
    y3 = (slope * (x1 - x3) - y1) % _FIELD
    return (x3, y3)


def _point_mul(scalar, point):
    scalar = int(scalar) % _ORDER
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result
