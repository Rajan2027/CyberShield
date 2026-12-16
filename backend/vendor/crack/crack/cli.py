"""Command-line entry point.

    crack generate --wordlist wordlists/top500.txt --count 10 --out practice.hashes
    crack dict practice.hashes --wordlist wordlists/top500.txt
    crack rules practice.hashes --wordlist wordlists/top500.txt
    crack brute practice.hashes --charset lower --max-len 4
    crack identify 5f4dcc3b5aa765d61d8327deb882cf99
    crack strength "Tr0ub4dor&3"
"""
from __future__ import annotations

import argparse
import sys

from crack import __version__
from crack.bruteforce import generate as brute_generate
from crack.bruteforce import resolve_charset, total_candidates
from crack.cracker import run_crack
from crack.generate import generate_practice_set, write_practice_set
from crack.hashers import HashError, identify, load_targets
from crack.rules import estimate_mutation_count, mutate_wordlist
from crack.strength import estimate
from crack.wordlist import load_wordlist


def _print_progress(attempts: int, elapsed: float) -> None:
    rate = attempts / elapsed if elapsed > 0 else 0
    print(f"\r  tried {attempts:,} ({rate:,.0f}/s)", end="", file=sys.stderr, flush=True)


def _report(result, uncracked, targets, started_label: str) -> int:
    print(file=sys.stderr)
    print(f"{started_label}: {result.attempts:,} attempts in {result.duration_seconds:.2f}s "
          f"({result.rate():,.0f}/s)")
    if result.cracked:
        print(f"Cracked {len(result.cracked)}/{len(targets)}:")
        for label, password in sorted(result.cracked.items()):
            print(f"  {label}: {password}")
    if uncracked:
        print(f"Not cracked ({len(uncracked)}): {', '.join(uncracked)}")
    return 0 if not uncracked else 1


def cmd_generate(args: argparse.Namespace) -> int:
    rows = generate_practice_set(args.wordlist, args.count, algo=args.algo, use_salt=args.salt, seed=args.seed)
    write_practice_set(rows, args.algo, args.out, args.answers)
    print(f"Wrote {len(rows)} hash(es) to {args.out} ({args.algo}{', salted' if args.salt else ''})")
    print(f"Answer key (don't peek!): {args.answers}")
    return 0


def cmd_identify(args: argparse.Namespace) -> int:
    try:
        guesses = identify(args.hash)
    except HashError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"{len(args.hash.strip())} hex characters. Plausible algorithm(s): {', '.join(guesses)}")
    print("(Length alone can't prove an algorithm - several hash functions share lengths.)")
    return 0


def cmd_dict(args: argparse.Namespace) -> int:
    try:
        targets = load_targets(args.hashfile)
        words = load_wordlist(args.wordlist)
    except (HashError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(f"Loaded {len(targets)} target(s), {len(words)} dictionary word(s).", file=sys.stderr)
    result, uncracked = run_crack(targets, iter(words), on_progress=_print_progress)
    return _report(result, uncracked, targets, "Dictionary attack")


def cmd_rules(args: argparse.Namespace) -> int:
    try:
        targets = load_targets(args.hashfile)
        words = load_wordlist(args.wordlist)
    except (HashError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    est = estimate_mutation_count(len(words))
    print(f"Loaded {len(targets)} target(s), {len(words)} base word(s), "
          f"~{est:,} mutated candidates.", file=sys.stderr)
    result, uncracked = run_crack(targets, mutate_wordlist(words), on_progress=_print_progress)
    return _report(result, uncracked, targets, "Rule-based attack")


def cmd_brute(args: argparse.Namespace) -> int:
    try:
        targets = load_targets(args.hashfile)
        charset = resolve_charset(args.charset)
    except (HashError, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    total = total_candidates(charset, args.min_len, args.max_len)
    print(f"Loaded {len(targets)} target(s). Charset '{args.charset}' ({len(charset)} chars), "
          f"lengths {args.min_len}-{args.max_len}: {total:,} possible candidates.", file=sys.stderr)
    if total > 50_000_000 and not args.yes:
        print("That's a lot of candidates and could take a long time. Re-run with --yes to proceed anyway, "
              "or narrow --charset/--max-len.", file=sys.stderr)
        return 1
    candidates = brute_generate(charset, args.min_len, args.max_len)
    result, uncracked = run_crack(targets, candidates, max_attempts=args.max_attempts, on_progress=_print_progress)
    return _report(result, uncracked, targets, "Brute force")


def cmd_strength(args: argparse.Namespace) -> int:
    r = estimate(args.password)
    print(f"Password: {'*' * len(r.password)} (length {r.length})")
    print(f"Estimated charset size: {r.charset_size}  |  entropy: ~{r.entropy_bits} bits")
    print(f"On a list of extremely common passwords: {'YES' if r.is_common_password else 'no'}")
    print("Rough time to brute-force this length/charset at various hash speeds (illustrative, not exact):")
    for name, duration in r.crack_time_estimates.items():
        print(f"  {name:<28} {duration}")
    for note in r.notes:
        print(f"  - {note}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="crack", description="Offline password/hash cracking lab.")
    p.add_argument("--version", action="version", version=f"crack {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("generate", help="create your own practice hash file + answer key")
    g.add_argument("--wordlist", required=True)
    g.add_argument("--count", type=int, default=10)
    g.add_argument("--algo", default="md5", choices=["md5", "sha1", "sha256", "sha512"])
    g.add_argument("--salt", action="store_true", help="use a per-password salt")
    g.add_argument("--seed", type=int, default=None, help="for reproducible practice sets")
    g.add_argument("--out", default="practice.hashes")
    g.add_argument("--answers", default="practice.answers")
    g.set_defaults(func=cmd_generate)

    idt = sub.add_parser("identify", help="guess the algorithm of a bare hex hash by length")
    idt.add_argument("hash")
    idt.set_defaults(func=cmd_identify)

    d = sub.add_parser("dict", help="dictionary attack")
    d.add_argument("hashfile")
    d.add_argument("--wordlist", required=True)
    d.set_defaults(func=cmd_dict)

    r = sub.add_parser("rules", help="dictionary attack with common mutations (case, leet, suffixes)")
    r.add_argument("hashfile")
    r.add_argument("--wordlist", required=True)
    r.set_defaults(func=cmd_rules)

    b = sub.add_parser("brute", help="brute force over a character set")
    b.add_argument("hashfile")
    b.add_argument("--charset", default="lower")
    b.add_argument("--min-len", type=int, default=1)
    b.add_argument("--max-len", type=int, default=4)
    b.add_argument("--max-attempts", type=int, default=None)
    b.add_argument("--yes", action="store_true", help="proceed even if the search space is huge")
    b.set_defaults(func=cmd_brute)

    s = sub.add_parser("strength", help="estimate a password's strength (no hashing involved)")
    s.add_argument("password")
    s.set_defaults(func=cmd_strength)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
