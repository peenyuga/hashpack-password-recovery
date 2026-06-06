"""Command line interface for Hashpack Password Recovery."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .recovery import (
    KeystoreError,
    check_mnemonic,
    derive_candidates,
    scan_directory,
    scan_keystore,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashpack-password-recovery",
        description="Offline recovery toolkit for wallet backups and recovery phrases.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="test candidate passphrases against a keystore")
    scan.add_argument("keystore", type=Path, help="path to a single keystore file")
    scan.add_argument("--base", required=True, help="base passphrase fragment")
    scan.add_argument("--affix", action="append", default=[], help="affix to combine")
