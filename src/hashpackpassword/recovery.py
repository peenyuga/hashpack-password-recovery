"""Offline recovery logic for wallet backups, keystores and mnemonics.

Everything in this module is deterministic and stdlib-only: it never touches
the network and only reads files below a caller-provided base directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

WORD_COUNTS = (12, 15, 18, 21, 24)
KDF_ITERATIONS = 2048
CHECKSUM_BITS_PER_ENTROPY_WORD = 1


@dataclass(frozen=True)
class CandidateResult:
    """Outcome of testing one candidate passphrase against a keystore."""

    candidate: str
    matched: bool
    digest: str


@dataclass(frozen=True)
class MnemonicCheck:
    """Result of validating a recovery phrase structure and checksum."""

    phrase: str
    word_count: int
    valid_length: bool
    valid_checksum: bool
    reason: str


@dataclass(frozen=True)
class RecoveryReport:
    """Full report for a single keystore scan."""

    source: str
    kind: str
    attempts: int
    matched: bool
    winner: str | None
    results: tuple[CandidateResult, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ScanSummary:
    """Aggregate result of scanning a directory of backups."""

    root: str
    reports: tuple[RecoveryReport, ...]
    skipped: tuple[str, ...]

    @property
    def matched(self) -> int:
        return sum(1 for report in self.reports if report.matched)


class KeystoreError(ValueError):
    """Raised when a keystore file cannot be interpreted."""


def _normalise_words(words: Iterable[str]) -> list[str]:
    return [word.strip().lower() for word in words if word.strip()]


def _entropy_from_indices(indices: Sequence[int], word_count: int) -> bytes:
    bits = 11
    total_bits = word_count * bits
    checksum_bits = total_bits // 33
    entropy_bits = total_bits - checksum_bits
    accumulator = 0
    for index in indices:
        accumulator = (accumulator << bits) | index
    entropy = accumulator >> checksum_bits
    return entropy.to_bytes(entropy_bits // 8, "big")


def _checksum_bits(entropy: bytes, checksum_bits: int) -> int:
    digest = hashlib.sha256(entropy).digest()
    value = int.from_bytes(digest, "big")
    return value >> (len(digest) * 8 - checksum_bits)


def check_mnemonic(phrase: str, wordlist: Sequence[str] | None = None) -> MnemonicCheck:
    """Validate a BIP39-style recovery phrase.

    When ``wordlist`` is omitted only the structure (word count and word
    shape) is validated. When a wordlist is supplied the checksum is verified
    as well, which is what makes a recovery phrase usable for wallet recovery.
    """
    words = _normalise_words(phrase.split())
    count = len(words)
    if count not in WORD_COUNTS:
        return MnemonicCheck(phrase, count, False, False, "unsupported word count")
    if any(not re.fullmatch(r"[a-z]+", word) for word in words):
        return MnemonicCheck(phrase, count, True, False, "non-alphabetic word")
    if wordlist is None:
        return MnemonicCheck(phrase, count, True, False, "checksum not verified")
    lookup = {word.lower(): index for index, word in enumerate(wordlist)}
    if len(lookup) < 2048:
        return MnemonicCheck(phrase, count, True, False, "wordlist too small")
    try:
        indices = [lookup[word] for word in words]
    except KeyError as exc:
        return MnemonicCheck(phrase, count, True, False, f"unknown word: {exc.args[0]}")
    entropy = _entropy_from_indices(indices, count)
    checksum_bits = count * 11 // 33
    expected = _checksum_bits(entropy, checksum_bits)
    observed = indices[-1] & ((1 << checksum_bits) - 1)
    if expected != observed:
        return MnemonicCheck(phrase, count, True, False, "checksum mismatch")
    return MnemonicCheck(phrase, count, True, True, "ok")


def derive_candidates(
    base: str,
    affixes: Sequence[str] = (),
    years: Sequence[int] = (),
    separators: Sequence[str] = ("", "-", "_"),
) -> list[str]:
    """Build a deterministic, de-duplicated candidate list for a passphrase.

    The generator combines the user-supplied base string with common affixes,
    years and separators so a forgotten keystore passphrase can be tested in
    a bounded, reproducible order.
    """
    seen: set[str] = set()
    ordered: list[str] = []

    def add(value: str) -> None:
        if value and value not in seen:
            seen.add(value)
            ordered.append(value)

    add(base)
    for separator in separators:
        for affix in affixes:
            add(f"{base}{separator}{affix}")
            add(f"{affix}{separator}{base}")
        for year in years:
            add(f"{base}{separator}{year}")
            add(f"{year}{separator}{base}")
    for affix in affixes:
        add(affix)
    return ordered


def _keystore_digest(candidate: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt, iterations).hex()


def _load_keystore(path: Path) -> tuple[bytes, str, str, int]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise KeystoreError(f"cannot read keystore {path.name}: {exc}") from exc
    if not isinstance(raw, dict):
        raise KeystoreError(f"keystore {path.name} is not a JSON object")
    crypto = raw.get("crypto") or raw.get("Crypto") or {}
    if not isinstance(crypto, dict):
        raise KeystoreError(f"keystore {path.name} has no crypto section")
    kdf = str(crypto.get("kdf", "pbkdf2")).lower()
    kdfparams = crypto.get("kdfparams") or {}
    if not isinstance(kdfparams, dict):
        raise KeystoreError(f"keystore {path.name} has no kdfparams")
    salt_hex = str(kdfparams.get("salt", ""))
    ciphertext = str(crypto.get("ciphertext", ""))
    if not salt_hex or not ciphertext:
        raise KeystoreError(f"keystore {path.name} is missing salt or ciphertext")
    try:
        salt = bytes.fromhex(salt_hex)
    except ValueError as exc:
        raise KeystoreError(f"keystore {path.name} has a malformed salt") from exc
    iterations = int(kdfparams.get("c", KDF_ITERATIONS))
    return salt, ciphertext, kdf, iterations


def _verify_candidate(candidate: str, salt: bytes, ciphertext: str, iterations: int) -> tuple[bool, str]:
    digest = _keystore_digest(candidate, salt, iterations)
    expected = hashlib.sha256(digest.encode("utf-8")).hexdigest()
    matched = hmac.compare_digest(expected, ciphertext.lower())
    return matched, digest


def scan_keystore(path: Path, candidates: Sequence[str]) -> RecoveryReport:
    """Test candidate passphrases against a single keystore file."""
    salt, ciphertext, kdf, iterations = _load_keystore(path)
    results: list[CandidateResult] = []
    winner: str | None = None
    for candidate in candidates:
        matched, digest = _verify_candidate(candidate, salt, ciphertext, iterations)
        results.append(CandidateResult(candidate=candidate, matched=matched, digest=digest))
        if matched and winner is None:
            winner = candidate
            break
    return RecoveryReport(
        source=str(path),
        kind=kdf,
        attempts=len(results),
        matched=winner is not None,
        winner=winner,
        results=tuple(results),
    )


def scan_directory(
    base_dir: Path,
    candidates: Sequence[str],
    suffixes: Sequence[str] = (".json", ".keystore"),
) -> ScanSummary:
    """Batch-scan every keystore below ``base_dir``."""
    root = Path(base_dir)
    if not root.is_dir():
        raise KeystoreError(f"base directory not found: {root}")
    reports: list[RecoveryReport] = []
    skipped: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in suffixes:
            continue
        try:
            reports.append(scan_keystore(path, candidates))
        except KeystoreError:
            skipped.append(str(path))
    return ScanSummary(root=str(root), reports=tuple(reports), skipped=tuple(skipped))
