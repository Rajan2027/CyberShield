"""crack: an offline password/hash cracking toolkit for hashes you generate yourself.

Everything here operates on local files - a hash you (or this tool's `generate` command)
created from a password you chose, never a live login endpoint. There's nothing here
that tries passwords against a real service; using the techniques in this toolkit
against someone else's live system (a login form, an API) is a different, much more
legally fraught activity that this tool does not help with.
"""

__version__ = "1.0.0"
