import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from hashpackpassword.recovery import (
    check_mnemonic,
    derive_candidates,
    scan_directory,
    scan_keystore,
)


def build_keystore(asset: str, salt: bytes, iterations: int = 2048) -> dict:
    digest = hashlib.pbkdf2_hmac("sha256", asset.encode("utf-8"), salt, iterations).hex()
    ciphertext = hashlib.sha256(digest.encode("utf-8")).hexdigest()
    return {
        "version": 3,
        "crypto": {
            "kdf": "pbkdf2",
            "kdfparams": {"salt": salt.hex(), "c": iterations},
            "ciphertext": ciphertext,
        },
    }


class DeriveCandidatesTests(unittest.TestCase):
