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
    def test_combines_base_with_affixes_and_years(self) -> None:
        candidates = derive_candidates("vault", affixes=["wallet"], years=[2024])
        self.assertEqual(candidates[0], "vault")
        self.assertIn("vault-wallet", candidates)
        self.assertIn("wallet_vault", candidates)
        self.assertIn("vault2024", candidates)
        self.assertEqual(len(candidates), len(set(candidates)))


class ScanKeystoreTests(unittest.TestCase):
    def test_finds_matching_candidate_in_batch_scan(self) -> None:
        salt = b"hashpack-salt-01"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keystore = build_keystore("vault-2024", salt)
            (root / "backup.json").write_text(json.dumps(keystore), encoding="utf-8")
            candidates = derive_candidates("vault", affixes=["wallet"], years=[2024])
            report = scan_keystore(root / "backup.json", candidates)
            self.assertTrue(report.matched)
            self.assertEqual(report.winner, "vault-2024")
            summary = scan_directory(root, candidates)
            self.assertEqual(summary.matched, 1)
            self.assertEqual(len(summary.reports), 1)


class MnemonicCheckTests(unittest.TestCase):
    def test_rejects_unsupported_word_count(self) -> None:
        result = check_mnemonic("alpha beta gamma delta")
        self.assertFalse(result.valid_length)
        self.assertEqual(result.reason, "unsupported word count")

    def test_accepts_twelve_alphabetic_words_without_wordlist(self) -> None:
        phrase = " ".join(["alpha"] * 12)
        result = check_mnemonic(phrase)
        self.assertTrue(result.valid_length)
        self.assertFalse(result.valid_checksum)
        self.assertEqual(result.word_count, 12)


if __name__ == "__main__":
    unittest.main()
