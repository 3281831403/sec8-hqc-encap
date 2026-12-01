"""Public smoke tests for HQC encapsulation."""

from __future__ import annotations

import pytest

from hqcencap import (
    SETS,
    bit_weight,
    canonical_tail,
    decode_ciphertext,
    decode_public_key,
    encapsulate,
    encode_ciphertext,
    encode_public_key,
    open_encapsulation_session,
    parameters,
)

SEED = bytes(range(40))
MESSAGE = b"\x2a\x2b"


def vector(n, weight, shift=0):
    """A canonical packed vector with exactly the requested number of set bits."""
    data = bytearray((n + 7) // 8)
    for index in range(weight):
        position = (index * 37 + shift) % n
        data[position // 8] |= 1 << (position % 8)
    return bytes(data)


def coins(name="HQC-128", r2_weight=None, e_weight=None, salt=None, shift=0):
    table = parameters(name)
    left = table["w_r"] if r2_weight is None else r2_weight
    right = table["w_e"] if e_weight is None else e_weight
    return {
        "r2": vector(table["n"], left, shift),
        "e": vector(table["n"], right, shift + 11),
        "salt": bytes(range(16)) if salt is None else salt,
    }


def public_key(name="HQC-128"):
    table = parameters(name)
    return encode_public_key(SEED, vector(table["n"], 0))


def test_parameter_sizes_follow_the_packed_vector() -> None:
    expected = {
        "HQC-128": (17669, 16, 66, 75, 75, 2209, 2249, 4434),
        "HQC-192": (35851, 24, 131, 114, 114, 4482, 4522, 8980),
        "HQC-256": (57637, 32, 131, 149, 149, 7205, 7245, 14426),
    }
    for name, (n, k, w, w_e, w_r, n_bytes, pk_len, ct_len) in expected.items():
        table = parameters(name)
        assert (table["n"], table["k"], table["w"], table["w_e"], table["w_r"]) == (
            n,
            k,
            w,
            w_e,
            w_r,
        )
        assert table["n_bytes"] == n_bytes
        assert table["pk_len"] == pk_len and table["ct_len"] == ct_len
        assert table["spare_bits"] == n_bytes * 8 - n
    with pytest.raises(ValueError):
        parameters("HQC-512")


def test_padding_bits_are_not_part_of_the_vector() -> None:
    table = parameters()
    n = table["n"]
    n_bytes = table["n_bytes"]
    polluted = bytearray(n_bytes)
    polluted[-1] = 0x80
    with pytest.raises(ValueError):
        canonical_tail(bytes(polluted), n)
    assert bit_weight(bytes(polluted), n) == 0
    busy = bytearray(n_bytes)
    busy[-1] = 0x1F
    assert bit_weight(bytes(busy), n) == 5
    assert canonical_tail(bytes(busy), n) == bytes(busy)
    with pytest.raises(ValueError):
        canonical_tail(bytes(n_bytes - 1), n)


def test_coin_weights_are_exact() -> None:
    table = parameters()
    key = public_key()
    light = encapsulate(key, MESSAGE, coins(r2_weight=table["w_r"] - 1))
    assert light["state"] == "rejected"
    assert light["stage"] == "weight"
    assert light["reason"] == "bad_weight"
    heavy = encapsulate(key, MESSAGE, coins(e_weight=table["w_e"] + 1))
    assert heavy["state"] == "rejected"
    assert heavy["reason"] == "bad_weight"
    good = encapsulate(key, MESSAGE, coins())
    assert good["state"] == "encapsulated"
    assert good["stage"] == "settle"
    assert len(good["ciphertext"]) == table["ct_len"]


def test_salt_binds_the_ciphertext_and_the_secret() -> None:
    table = parameters()
    key = public_key()
    first = encapsulate(key, MESSAGE, coins(salt=bytes(16)))
    second = encapsulate(key, MESSAGE, coins(salt=bytes([9]) * 16))
    assert first["ciphertext"] != second["ciphertext"]
    assert first["shared_secret"] != second["shared_secret"]
    assert encapsulate(key, MESSAGE, coins(salt=bytes(16))) == first
    parts = decode_ciphertext(first["ciphertext"])
    assert len(parts["u"]) == table["n_bytes"]
    assert len(parts["v"]) == table["n_bytes"]
    assert parts["salt"] == bytes(16)
    assert encode_ciphertext("HQC-128", parts["u"], parts["v"], parts["salt"]) == (
        first["ciphertext"]
    )
    with pytest.raises(ValueError):
        decode_ciphertext(first["ciphertext"] + b"\x00")
    with pytest.raises(ValueError):
        decode_ciphertext(first["ciphertext"][:-1])


def test_strength_policy_and_message_length() -> None:
    key = public_key()
    assert encapsulate(key, MESSAGE, coins(), policy={"min_strength": 128})["state"] == (
        "encapsulated"
    )
    refused = encapsulate(key, MESSAGE, coins(), policy={"min_strength": 192})
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["reason"] == "insufficient_strength"
    for bad in (b"", b"\x01", b"\x01\x02\x03"):
        result = encapsulate(key, bad, coins())
        assert result["state"] == "rejected"
        assert result["reason"] == "bad_message"
    session = open_encapsulation_session(key, MESSAGE, coins())
    assert session["stages"] == [
        "parse_pk",
        "canonical",
        "weight",
        "policy",
        "derive",
        "settle",
    ]
    assert decode_public_key(key)["name"] == "HQC-128"
    assert set(SETS) >= {"HQC-128", "HQC-192", "HQC-256"}