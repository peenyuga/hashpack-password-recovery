"""Hashpack Password Recovery: offline recovery helpers for wallet backups."""

from .recovery import (
    CandidateResult,
    MnemonicCheck,
    RecoveryReport,
    ScanSummary,
    check_mnemonic,
    derive_candidates,
    scan_directory,
    scan_keystore,
)

__all__ = [
    "CandidateResult",
    "MnemonicCheck",
    "RecoveryReport",
    "ScanSummary",
    "check_mnemonic",
    "derive_candidates",
    "scan_directory",
    "scan_keystore",
]

__version__ = "1.0.0"
