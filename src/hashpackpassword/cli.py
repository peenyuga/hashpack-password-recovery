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
