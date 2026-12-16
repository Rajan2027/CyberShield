"""Hash computation and identification for the handful of algorithms this lab covers.

Format for a "target" line in a hash file: `algo:hash` or `algo:salt:hash` (salt applied
as `sha256((salt + password).encode())` - a simple, explicit scheme chosen for teaching
clarity, not a real KDF). `identify()` guesses the algorithm from a bare hex string by
length alone, which is inherently ambiguous (SHA-224 and others share lengths with
others) - it's a hint, not a certainty, and says so.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

ALGORITHMS = {
    "md5": (hashlib.md5, 32),
    "sha1": (hashlib.sha1, 40),
    "sha256": (hashlib.sha256, 64),
    "sha512": (hashlib.sha512, 128),
}

# length -> list of (algo, confidence_note) - several algorithms can share a hex length.
LENGTH_HINTS: dict[int, list[str]] = {
    32: ["md5"],
    40: ["sha1"],
    56: ["sha224 (not supported by this lab)"],
    64: ["sha256", "sha3-256 (not supported by this lab)"],
    96: ["sha384 (not supported by this lab)"],
    128: ["sha512", "sha3-512 (not supported by this lab)"],
}


class HashError(ValueError):
    pass


@dataclass(frozen=True)
class Target:
    """One hash to crack, with everything needed to re-check a candidate against it."""
    label: str  # e.g. a username, or just the line number - for reporting only
    algo: str
    salt: str | None
    digest_hex: str


def compute_hash(password: str, algo: str, salt: str | None = None) -> str:
    if algo not in ALGORITHMS:
        raise HashError(f"unsupported algorithm: {algo} (supported: {', '.join(ALGORITHMS)})")
    fn, _ = ALGORITHMS[algo]
    material = (salt + password) if salt else password
    return fn(material.encode("utf-8")).hexdigest()


def identify(hash_hex: str) -> list[str]:
    """Returns the plausible algorithm name(s) for a bare hex digest, by length. This is
    a guess, not proof - several algorithms this lab doesn't support share lengths with
    ones it does."""
    h = hash_hex.strip().lower()
    if not h or any(c not in "0123456789abcdef" for c in h):
        raise HashError("not a hex string")
    return LENGTH_HINTS.get(len(h), [f"unknown (length {len(h)} doesn't match any known common digest)"])


def parse_target_line(line: str, label: str) -> Target:
    """Parses one line of a hash file: `algo:hash` or `algo:salt:hash`."""
    parts = line.strip().split(":")
    if len(parts) == 2:
        algo, digest = parts
        salt = None
    elif len(parts) == 3:
        algo, salt, digest = parts
    else:
        raise HashError(f"malformed line (expected algo:hash or algo:salt:hash): {line!r}")
    algo = algo.strip().lower()
    digest = digest.strip().lower()
    if algo not in ALGORITHMS:
        raise HashError(f"unsupported algorithm '{algo}' (supported: {', '.join(ALGORITHMS)})")
    _, expected_len = ALGORITHMS[algo]
    if len(digest) != expected_len or any(c not in "0123456789abcdef" for c in digest):
        raise HashError(f"hash for {algo} should be {expected_len} hex characters, got: {digest!r}")
    return Target(label=label, algo=algo, salt=salt, digest_hex=digest)


def load_targets(path: str) -> list[Target]:
    """Loads a hash file, one target per line, in any of:
        algo:hash                    (2 parts, auto-labeled by line number)
        algo:salt:hash               (3 parts, starts with a known algorithm name)
        label:algo:hash              (3 parts, first part is NOT a known algorithm name)
        label:algo:salt:hash         (4 parts)
    The 3-part case is disambiguated by checking whether the first field is one of this
    lab's supported algorithm names - if it is, there's no label; if not, it's a label.
    """
    targets = []
    with open(path, encoding="utf-8") as fh:
        for i, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) == 4 or (len(parts) == 3 and parts[0].lower() not in ALGORITHMS):
                label, rest = parts[0], ":".join(parts[1:])
            else:
                label, rest = str(i), line
            targets.append(parse_target_line(rest, label))
    return targets
