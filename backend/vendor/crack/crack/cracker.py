"""Checks a stream of candidate passwords against a set of hash targets, stopping each
target as soon as it's matched (and the whole run once every target is matched).
"""
from __future__ import annotations

import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from crack.hashers import Target, compute_hash


@dataclass
class CrackResult:
    cracked: dict[str, str] = field(default_factory=dict)  # label -> password found
    attempts: int = 0
    duration_seconds: float = 0.0
    stopped_early: bool = False  # True if every target was cracked before the candidates ran out

    def rate(self) -> float:
        return self.attempts / self.duration_seconds if self.duration_seconds > 0 else 0.0


def run_crack(targets: list[Target], candidates: Iterable[str], max_attempts: int | None = None,
             on_progress=None, progress_every: int = 50_000) -> tuple[CrackResult, list[str]]:
    """Tries each candidate against every not-yet-cracked target. Grouping targets by
    (algo, salt) means a candidate's hash is computed once per distinct (algo, salt)
    pair, not once per target - cracking ten targets that share the same algorithm and
    salt costs the same as cracking one.

    Returns (result, uncracked_labels). `on_progress(attempts, elapsed_seconds)` is
    called periodically if given.
    """
    remaining = {t.label: t for t in targets}
    # group by (algo, salt): within a group, every target's digest is compared against
    # the one hash computed for that group per candidate.
    groups: dict[tuple[str, str | None], list[Target]] = {}
    for t in targets:
        groups.setdefault((t.algo, t.salt), []).append(t)

    result = CrackResult()
    start = time.monotonic()
    if not remaining:
        result.stopped_early = True
        return result, []
    for candidate in candidates:
        result.attempts += 1
        for (algo, salt), group in groups.items():
            still_open = [t for t in group if t.label in remaining]
            if not still_open:
                continue
            digest = compute_hash(candidate, algo, salt)
            for t in still_open:
                if t.digest_hex == digest:
                    result.cracked[t.label] = candidate
                    del remaining[t.label]
        if on_progress and result.attempts % progress_every == 0:
            on_progress(result.attempts, time.monotonic() - start)
        if not remaining:
            result.stopped_early = True
            break
        if max_attempts is not None and result.attempts >= max_attempts:
            break
    result.duration_seconds = time.monotonic() - start
    return result, sorted(remaining.keys())
