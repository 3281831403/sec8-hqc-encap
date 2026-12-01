"""HQC encapsulation over a short ephemeral coin set.

A public key is a forty byte seed followed by the n bit vector h packed into
ceil(n / 8) bytes; the padding bits above n in the last byte are not part of the
vector and must be zero.  Encapsulation takes the ephemeral coins r2 and e from
the caller so that the weights and the padding can be checked before anything
is derived: r2 must weigh exactly w_r, e exactly w_e, both must be canonical,
the salt is sixteen bytes, the message is ceil(k / 8) bytes, and the shared
secret binds message, ciphertext and salt.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid hqc object"
DEFAULT_SET = "HQC-128"

SETS = {
    "HQC-128": {"n": 17669, "k": 16, "w": 66, "w_e": 75, "w_r": 75, "strength": 128},
    "HQC-192": {"n": 35851, "k": 24, "w": 131, "w_e": 114, "w_r": 114, "strength": 192},
    "HQC-256": {"n": 57637, "k": 32, "w": 131, "w_e": 149, "w_r": 149, "strength": 256},
}
SEED_LEN = 40
SALT_LEN = 16


def _xof(label, data, size):
    return hashlib.shake_128(label + b"|" + data).digest(size)


def _h(data):
    return hashlib.sha3_256(data).digest()


def _n_bytes(n):
    return (n + 7) // 8


def _msg_len(k):
    return (k + 7) // 8


def parameters(name=DEFAULT_SET):
    """Return the parameter set together with the derived object sizes."""
    if name not in SETS:
        raise ValueError(ERROR)
    entry = SETS[name]
    n = entry["n"]
    packed = _n_bytes(n)
    return {
        "name": name,
        "n": n,
        "k": entry["k"],
        "w": entry["w"],
        "w_e": entry["w_e"],
        "w_r": entry["w_r"],
        "strength": entry["strength"],
        "seed_len": SEED_LEN,
        "salt_len": SALT_LEN,
        "n_bytes": packed,
        "msg_len": _msg_len(entry["k"]),
        "pk_len": SEED_LEN + packed,
        "ct_len": 2 * packed + SALT_LEN,
        "spare_bits": packed * 8 - n,
    }


def canonical_tail(data, n):
    """Reject a packed vector whose padding bits above n are not zero."""
    raw = bytes(data)
    if len(raw) != _n_bytes(n):
        raise ValueError(ERROR)
    spare = len(raw) * 8 - n
    if spare and raw[-1] & (0xFF << (8 - spare)):
        raise ValueError(ERROR)
    return raw


def bit_weight(data, n):
    """Number of set bits in the first n bits of a packed vector."""
    raw = bytes(data)
    if len(raw) * 8 < n:
        raise ValueError(ERROR)
    full, rem = divmod(n, 8)
    total = 0
    for byte in raw[:full]:
        total += bin(byte).count("1")
    if rem:
        total += bin(raw[full] & (0xFF >> (8 - rem))).count("1")
    return total


def encode_public_key(seed, vector):
    seed_bytes = bytes(seed)
    if len(seed_bytes) != SEED_LEN:
        raise ValueError(ERROR)
    return seed_bytes + bytes(vector)


def decode_public_key(pk):
    """Split a public key into its seed and its packed h vector."""
    data = bytes(pk)
    for name in SETS:
        table = parameters(name)
        if table["pk_len"] == len(data):
            return {
                "name": name,
                "seed": data[:SEED_LEN],
                "h": data[SEED_LEN:],
                "n": table["n"],
            }
    raise ValueError(ERROR)


def decode_ciphertext(ciphertext, name=DEFAULT_SET):
    """Split a ciphertext into u, v and the salt."""
    table = parameters(name)
    data = bytes(ciphertext)
    if len(data) != table["ct_len"]:
        raise ValueError(ERROR)
    packed = table["n_bytes"]
    return {
        "name": name,
        "u": data[:packed],
        "v": data[packed : 2 * packed],
        "salt": data[2 * packed :],
    }


def encode_ciphertext(name, u, v, salt):
    table = parameters(name)
    packed = table["n_bytes"]
    if len(bytes(u)) != packed or len(bytes(v)) != packed:
        raise ValueError(ERROR)
    if len(bytes(salt)) != SALT_LEN:
        raise ValueError(ERROR)
    return bytes(u) + bytes(v) + bytes(salt)


def _check_coins(coins, table):
    if not isinstance(coins, dict):
        return "bad_coins"
    for key in ("r2", "e", "salt"):
        if key not in coins:
            return "bad_coins"
    r2 = bytes(coins["r2"])
    e = bytes(coins["e"])
    salt = bytes(coins["salt"])
    if len(salt) != SALT_LEN:
        return "bad_salt"
    if len(r2) != table["n_bytes"] or len(e) != table["n_bytes"]:
        return "bad_weight"
    try:
        canonical_tail(r2, table["n"])
        canonical_tail(e, table["n"])
    except ValueError:
        return "noncanonical"
    if bit_weight(r2, table["n"]) != table["w_r"]:
        return "bad_weight"
    if bit_weight(e, table["n"]) != table["w_e"]:
        return "bad_weight"
    return ""


def encapsulate(public_key, message, coins, policy=None):
    """Run the encapsulation stages and publish the ciphertext."""
    result = open_encapsulation_session(public_key, message, coins, policy)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "name": result["name"],
        "shared_secret": result["shared_secret"],
        "ciphertext": result["ciphertext"],
    }


def open_encapsulation_session(public_key, message, coins, policy=None):
    """Every stage of encapsulation, in order, with rollback on failure."""
    stages = ["parse_pk", "canonical", "weight", "policy", "derive", "settle"]
    result = {
        "state": "rejected",
        "stage": "parse_pk",
        "reason": "",
        "name": None,
        "shared_secret": None,
        "ciphertext": None,
        "stages": ["parse_pk"],
    }
    try:
        decoded = decode_public_key(public_key)
    except ValueError:
        result["reason"] = "malformed_public_key"
        return result
    table = parameters(decoded["name"])
    result["name"] = decoded["name"]
    result["stage"] = "canonical"
    try:
        canonical_tail(decoded["h"], table["n"])
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "noncanonical"
        return result
    result["stage"] = "weight"
    body = bytes(message)
    if len(body) != table["msg_len"]:
        result["reason"] = "bad_message"
        result["stages"] = stages[:3]
        return result
    fault = _check_coins(coins, table)
    if fault:
        result["reason"] = fault
        result["stages"] = stages[:3]
        return result
    result["stage"] = "policy"
    limit = 0
    if isinstance(policy, dict):
        limit = int(policy.get("min_strength", 0))
    if limit > table["strength"]:
        result["reason"] = "insufficient_strength"
        result["stages"] = stages[:4]
        return result
    result["stage"] = "derive"
    packed = table["n_bytes"]
    r2 = bytes(coins["r2"])
    e = bytes(coins["e"])
    salt = bytes(coins["salt"])
    seed = decoded["seed"]
    u = _xof(b"hqc-u", decoded["h"] + r2 + salt, packed)
    stream = _xof(b"hqc-v", seed + e + salt, packed)
    v = bytes(a ^ b for a, b in zip(stream, body.ljust(packed, b"\x00")))
    secret = _h(b"hqc-ss|" + body + u + v + salt)
    result["state"] = "encapsulated"
    result["stage"] = "settle"
    result["stages"] = stages
    result["shared_secret"] = secret
    result["ciphertext"] = u + v + salt
    return result