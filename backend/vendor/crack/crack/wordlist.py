"""Loading and deduplicating wordlists."""
from __future__ import annotations


def load_wordlist(path: str, max_words: int = 2_000_000) -> list[str]:
    """Reads one word per line, strips whitespace, drops blanks/comments, dedupes while
    preserving first-seen order (so a "most common first" list stays prioritized)."""
    seen: set[str] = set()
    words: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            w = raw.strip()
            if not w or w.startswith("#"):
                continue
            if w not in seen:
                seen.add(w)
                words.append(w)
            if len(words) >= max_words:
                break
    return words
