"""Public contract tests for the ecdsan nonce exercise."""

from ecdsan import (
    canonical_encode,
    check_nonce_range,
    detect_reuse,
    new_nonce,
    record_nonce,
    sign_batch,
)

ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def make_policy(**overrides):
    policy = {
        "order": ORDER,
        "private_key": 0x1234567890ABCDEF,
        "key_id": "merchant-7",
        "nonce_source": "csprng",
        "reuse_detection": True,
        "range_checks": True,
        "store": {},
        "entropy": b"public-entropy",
    }
    policy.update(overrides)
    return policy


def test_public_nonce_is_fresh_per_call():
    first = new_nonce(b"round-1", make_policy())
    second = new_nonce(b"round-1", make_policy())

    assert first != second
    assert 1 <= first < ORDER
    assert 1 <= second < ORDER


def test_public_nonce_range_rejects_boundaries():
    assert check_nonce_range(1, ORDER) is True
    assert check_nonce_range(ORDER - 1, ORDER) is True
    assert check_nonce_range(0, ORDER) is False
    assert check_nonce_range(ORDER, ORDER) is False


def test_public_reuse_detection_round_trip():
    store = {}
    digest = "a" * 64

    record_nonce(store, "merchant-7", digest)

    assert detect_reuse(store, "merchant-7", digest) is True
    assert detect_reuse(store, "merchant-7", "b" * 64) is False


def test_public_canonical_encoding_has_one_form():
    encoded = canonical_encode(1, 257)

    assert len(encoded) == 64
    assert encoded != canonical_encode(257, 1)
    assert encoded == (1).to_bytes(32, "big") + (257).to_bytes(32, "big")


def test_public_batch_requests_get_independent_nonces():
    items = [{"message": b"tx-1"}, {"message": b"tx-2"}]

    result = sign_batch(items, make_policy(store={}))
    signatures = result["signatures"]

    assert len(signatures) == 2
    assert signatures[0]["nonce_digest"] != signatures[1]["nonce_digest"]
    assert signatures[0]["r"] != signatures[1]["r"]