"""Regenerates every challenge artifact deterministically. Run this once to build the
project; re-running it is safe and reproduces byte-identical output (the two compiled
binaries will differ only in embedded build paths/timestamps that gcc may add, not in
behavior).
"""
from __future__ import annotations

import gen_crypto1
import gen_crypto2
import gen_forensics1
import gen_forensics2
import gen_rev1
import gen_rev2

if __name__ == "__main__":
    gen_crypto1.main()
    gen_crypto2.main()
    gen_rev1.main()
    gen_rev2.main()
    gen_forensics1.main()
    gen_forensics2.main()
    print("all challenge artifacts generated")
