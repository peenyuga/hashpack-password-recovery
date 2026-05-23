"""Offline recovery logic for wallet backups, keystores and mnemonics.

Everything in this module is deterministic and stdlib-only: it never touches
the network and only reads files below a caller-provided base directory.
"""

from __future__ import annotations
