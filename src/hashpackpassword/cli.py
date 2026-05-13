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
