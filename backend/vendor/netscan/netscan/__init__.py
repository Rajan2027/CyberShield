"""netscan: a small TCP connect-scan and banner-grab tool for hosts you own or have
explicit written permission to test.

Scanning a computer you don't control, without permission, is illegal in most
jurisdictions even if nothing is "broken" - it's treated like trying doors on a building
that isn't yours. This tool will not scan anything outside RFC 1918 private ranges or
loopback unless you pass --authorized, and every run prints a reminder of that rule.
"""

__version__ = "1.0.0"
