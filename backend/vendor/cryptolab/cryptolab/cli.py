"""Command-line entry point: run any of cryptolab's ciphers or attacks from the
shell, so the lab can be explored without writing Python. Every subcommand
operates purely in-process on data you supply (or that it generates itself for
a demo) - nothing here ever touches the network or a real system.
"""
from __future__ import annotations

import argparse
import os
import sys

from .breakers import crack_caesar, crack_repeating_xor, crack_vigenere
from .length_extension import VulnerableMac, forge_length_extension
from .padding_oracle import PaddingOracleService, decrypt_with_oracle


def _cmd_crack_caesar(args: argparse.Namespace) -> int:
    result = crack_caesar(args.ciphertext)
    print(f"best shift: {result.shift}")
    print(f"chi-squared score: {result.score:.2f} (lower is a better match to English)")
    print(f"plaintext: {result.plaintext}")
    return 0


def _cmd_crack_vigenere(args: argparse.Namespace) -> int:
    result = crack_vigenere(args.ciphertext, max_key_len=args.max_key_len)
    print(f"detected key length: {result.key_length}")
    print(f"recovered key: {result.key}")
    print(f"plaintext: {result.plaintext}")
    return 0


def _cmd_crack_xor(args: argparse.Namespace) -> int:
    with open(args.file, "rb") as f:
        data = f.read()
    result = crack_repeating_xor(data, max_key_len=args.max_key_len)
    print(f"detected key length: {result.key_length}")
    print(f"recovered key (hex): {result.key.hex()}")
    try:
        print(f"plaintext: {result.plaintext.decode('utf-8')}")
    except UnicodeDecodeError:
        print(f"plaintext (not valid utf-8, showing repr): {result.plaintext!r}")
    return 0


def _cmd_demo_padding_oracle(args: argparse.Namespace) -> int:
    key, iv = os.urandom(16), os.urandom(16)
    oracle = PaddingOracleService(key)
    plaintext = args.message.encode()
    ciphertext = oracle.encrypt(plaintext, iv)

    print("server holds a secret 16-byte AES key (never revealed to the attacker)")
    print(f"ciphertext (hex): {ciphertext.hex()}")
    print("running the padding-oracle attack (this makes many oracle queries)...")
    recovered = decrypt_with_oracle(oracle, iv, ciphertext)
    print(f"recovered plaintext: {recovered.decode()}")
    print(f"matches original: {recovered == plaintext}")
    return 0


def _cmd_demo_length_extension(args: argparse.Namespace) -> int:
    secret = os.urandom(args.secret_length)
    service = VulnerableMac(secret)
    message = args.message.encode()
    mac = service.tag(message)

    print(f"server holds a secret {args.secret_length}-byte key (never revealed to the attacker)")
    print(f"original message: {message!r}")
    print(f"original MAC (hex): {mac.hex()}")
    print(f"attacker knows (or guesses) the secret length: {args.secret_length}")

    forged = forge_length_extension(
        original_message=message,
        original_mac=mac,
        suffix=args.suffix.encode(),
        secret_length=args.secret_length,
    )
    print(f"forged message: {forged.message!r}")
    print(f"forged MAC (hex): {forged.mac.hex()}")
    print(f"server accepts forged message: {service.verify(forged.message, forged.mac)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptolab",
        description="A hands-on cryptography lab: break classic ciphers and run working "
        "attacks against toy vulnerable constructions.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p = subparsers.add_parser("crack-caesar", help="break a Caesar cipher by frequency analysis")
    p.add_argument("ciphertext")
    p.set_defaults(func=_cmd_crack_caesar)

    p = subparsers.add_parser("crack-vigenere", help="break a Vigenere cipher ciphertext-only")
    p.add_argument("ciphertext")
    p.add_argument("--max-key-len", type=int, default=20)
    p.set_defaults(func=_cmd_crack_vigenere)

    p = subparsers.add_parser("crack-xor", help="break repeating-key XOR on a binary file")
    p.add_argument("file")
    p.add_argument("--max-key-len", type=int, default=40)
    p.set_defaults(func=_cmd_crack_xor)

    p = subparsers.add_parser(
        "demo-padding-oracle",
        help="demo: recover a plaintext using only a CBC padding oracle's yes/no answers",
    )
    p.add_argument("--message", default="Attack at dawn! This message is secret.")
    p.set_defaults(func=_cmd_demo_padding_oracle)

    p = subparsers.add_parser(
        "demo-length-extension",
        help="demo: forge a valid MAC for an extended message without knowing the secret",
    )
    p.add_argument("--message", default="user=alice&admin=false")
    p.add_argument("--suffix", default="&admin=true")
    p.add_argument("--secret-length", type=int, default=16)
    p.set_defaults(func=_cmd_demo_length_extension)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
