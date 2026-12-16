"""Password and hash adapters over the ``crack`` engine. Everything is offline and bounded."""
from __future__ import annotations

import dataclasses
import itertools
import os
import random
import tempfile
from collections.abc import Iterable

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

import backend.routes  # noqa: F401  (vendor sys.path)
from backend.routes.common import MAX_TEXT_BYTES, read_upload
from crack.bruteforce import CHARSETS, generate as brute_generate, total_candidates
from crack.cracker import run_crack
from crack.hashers import ALGORITHMS, HashError, Target, compute_hash, identify, load_targets
from crack.rules import mutate, mutate_wordlist
from crack.strength import estimate

router = APIRouter(prefix="/api/password", tags=["password"])

MAX_BRUTE_CANDIDATES = 100_000
MAX_WORDLIST_WORDS = 50_000
MAX_TARGETS = 100
MAX_PRACTICE = 50
_HEX = set("0123456789abcdef")
_BUNDLED_WORDLIST = backend.routes.VENDOR_DIR / "crack" / "wordlists" / "top500.txt"
_WARNING = "Offline educational exercise on digests you supply. Never use these techniques against a system you do not own."


def _algorithm(name: str) -> str:
    name = (name or "").strip().lower()
    if name not in ALGORITHMS:
        raise HTTPException(422, f"Unsupported algorithm '{name}'. Choose one of: {', '.join(ALGORITHMS)}.")
    return name


def _digest(value: str, algorithm: str) -> str:
    digest = (value or "").strip().lower()
    expected = ALGORITHMS[algorithm][1]
    if len(digest) != expected or not set(digest) <= _HEX:
        raise HTTPException(422, f"A {algorithm} digest is {expected} hexadecimal characters.")
    return digest


def _words(value: list[str] | str | None) -> list[str]:
    if value is None:
        return []
    items = value.splitlines() if isinstance(value, str) else value
    words = [w.strip() for w in items if isinstance(w, str) and w.strip()]
    if len(words) > MAX_WORDLIST_WORDS:
        raise HTTPException(422, f"Wordlists are limited to {MAX_WORDLIST_WORDS:,} words.")
    return list(dict.fromkeys(words))


def _bundled_words() -> list[str]:
    with open(_BUNDLED_WORDLIST, encoding="utf-8", errors="replace") as handle:
        return [w for w in (line.strip() for line in handle) if w and not w.startswith("#")]


def _run(targets: list[Target], candidates: Iterable[str], method: str, limit: int = MAX_BRUTE_CANDIDATES) -> dict:
    result, uncracked = run_crack(targets, itertools.islice(candidates, limit))
    return {
        "method": method, "target_count": len(targets), "cracked_count": len(result.cracked),
        "cracked": result.cracked, "uncracked": uncracked, "attempts": result.attempts,
        "duration_seconds": round(result.duration_seconds, 4), "candidate_limit": limit, "warning": _WARNING,
    }


def _single(digest: str, algorithm: str, salt: str | None) -> list[Target]:
    algorithm = _algorithm(algorithm)
    return [Target(label="target", algo=algorithm, salt=(salt or None), digest_hex=_digest(digest, algorithm))]


def _single_view(summary: dict) -> dict:
    password = summary["cracked"].get("target")
    return {**summary, "found": password is not None, "password": password}


class StrengthBody(BaseModel):
    password: str = Field(max_length=1024)


@router.post("/strength")
def strength(body: StrengthBody):
    data = dataclasses.asdict(estimate(body.password))
    data.pop("password", None)  # never echo the secret back
    return data


class HashBody(BaseModel):
    password: str = Field(max_length=MAX_TEXT_BYTES)
    algorithm: str = "sha256"
    salt: str | None = Field(default=None, max_length=256)


@router.post("/hash")
def hash_text(body: HashBody):
    algorithm = _algorithm(body.algorithm)
    return {"algorithm": algorithm, "digest": compute_hash(body.password, algorithm, body.salt or None),
            "salted": bool(body.salt),
            "note": "A plain, unsalted digest is a fingerprint, not a safe way to store a password."}


class IdentifyBody(BaseModel):
    digest: str = Field(max_length=512)


@router.post("/identify")
def identify_digest(body: IdentifyBody):
    try:
        guesses = identify(body.digest)
    except HashError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {"length": len(body.digest.strip()), "candidates": guesses,
            "note": "Length alone cannot prove the algorithm; several functions share digest sizes."}


class DictionaryBody(BaseModel):
    digest: str
    algorithm: str = "sha256"
    salt: str | None = None
    wordlist: list[str] | str | None = None


@router.post("/audit")
@router.post("/dictionary-attack")
def dictionary_attack(body: DictionaryBody):
    targets = _single(body.digest, body.algorithm, body.salt)
    words = _words(body.wordlist) or _bundled_words()
    return _single_view(_run(targets, iter(words), "dictionary"))


@router.post("/rule-attack")
def rule_attack(body: DictionaryBody):
    targets = _single(body.digest, body.algorithm, body.salt)
    words = _words(body.wordlist) or _bundled_words()
    return _single_view(_run(targets, mutate_wordlist(words), "rules"))


class BruteBody(BaseModel):
    digest: str
    algorithm: str = "sha256"
    salt: str | None = None
    charset: str = "lower"
    min_len: int = Field(1, ge=1, le=12)
    max_len: int = Field(3, ge=1, le=12)


def _charset(name: str) -> str:
    if name in CHARSETS:
        return CHARSETS[name]
    chars = "".join(dict.fromkeys(name or ""))
    if not 1 <= len(chars) <= 94:
        raise HTTPException(422, f"Unknown charset. Choose one of: {', '.join(CHARSETS)}.")
    return chars


def _brute_candidates(charset: str, min_len: int, max_len: int) -> Iterable[str]:
    if min_len > max_len:
        raise HTTPException(422, "min_len must not exceed max_len.")
    total = total_candidates(charset, min_len, max_len)
    if total > MAX_BRUTE_CANDIDATES:
        raise HTTPException(422, f"That search space is {total:,} candidates; the limit is {MAX_BRUTE_CANDIDATES:,}. "
                                 "Use a smaller character set or shorter length.")
    return brute_generate(charset, min_len, max_len)


@router.post("/brute-force")
def brute_force(body: BruteBody):
    targets = _single(body.digest, body.algorithm, body.salt)
    candidates = _brute_candidates(_charset(body.charset), body.min_len, body.max_len)
    return _single_view(_run(targets, candidates, "brute-force"))


class PracticeBody(BaseModel):
    wordlist: list[str] | str | None = None
    count: int = Field(10, ge=1, le=MAX_PRACTICE)
    algorithm: str = "md5"
    salted: bool = False
    seed: int | None = None


@router.post("/practice-set")
def practice_set(body: PracticeBody):
    algorithm = _algorithm(body.algorithm)
    words = _words(body.wordlist) or _bundled_words()
    rng = random.Random(body.seed)
    rows = []
    for index in range(body.count):
        password = rng.choice(list(mutate(rng.choice(words))))
        salt = f"salt{index}" if body.salted else None
        rows.append({"label": f"user{index + 1}", "password": password, "salt": salt,
                     "digest": compute_hash(password, algorithm, salt)})
    lines = [f"{r['label']}:{algorithm}:{r['salt']}:{r['digest']}" if r["salt"] else f"{r['label']}:{algorithm}:{r['digest']}"
             for r in rows]
    return {"algorithm": algorithm, "salted": body.salted, "count": len(rows), "hashes": "\n".join(lines) + "\n",
            "answer_key": {r["label"]: r["password"] for r in rows},
            "note": "Save the hashes as a .hashes file and try the audits before reading the answer key."}


def _load_targets(raw: bytes) -> list[Target]:
    fd, path = tempfile.mkstemp(prefix="cs-hashes-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        try:
            targets = load_targets(path)
        except (HashError, UnicodeError) as exc:
            raise HTTPException(422, str(exc)) from exc
    finally:
        os.unlink(path)
    if not targets:
        raise HTTPException(422, "The hash file contains no targets.")
    if len(targets) > MAX_TARGETS:
        raise HTTPException(422, f"Hash files are limited to {MAX_TARGETS} targets.")
    return targets


@router.post("/multi-attack")
async def multi_attack(hash_file: UploadFile = File(...), wordlist_file: UploadFile | None = File(None),
                       mode: str = Form("dictionary"), charset_name: str = Form("lower"),
                       min_len: int = Form(1), max_len: int = Form(3)):
    targets = _load_targets(await read_upload(hash_file, MAX_TEXT_BYTES))
    mode = (mode or "dictionary").lower()
    if mode == "brute":
        return _run(targets, _brute_candidates(_charset(charset_name), min_len, max_len), "brute-force")
    if mode not in {"dictionary", "rules"}:
        raise HTTPException(422, "mode must be dictionary, rules or brute.")
    words = _bundled_words()
    if wordlist_file is not None:
        text = (await read_upload(wordlist_file, MAX_TEXT_BYTES)).decode("utf-8", errors="replace")
        words = _words(text) or words
    return _run(targets, iter(words) if mode == "dictionary" else mutate_wordlist(words), mode)
