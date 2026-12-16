"""
Crypto Misuse Detector
-------------------------
Static analysis for cryptographic misuse in Python source: weak/broken
algorithms (MD5/SHA1 for security purposes, DES/RC4, ECB mode), insecure
randomness for security-sensitive values, hardcoded keys/IVs, disabled
TLS verification, and undersized keys.

Uses Python's `ast` module — real parsing of real syntax, not regex
pattern matching — so it understands actual call structure (which
function is being called, with which keyword arguments) rather than
guessing from text patterns.
"""

__version__ = "0.1.0"
