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
    scan.add_argument("--year", action="append", type=int, default=[], help="year to combine")
    scan.add_argument("--json", action="store_true", help="emit JSON output")

    batch = sub.add_parser("batch", help="scan a directory of keystores")
    batch.add_argument("directory", type=Path, help="directory containing keystores")
    batch.add_argument("--base", required=True, help="base passphrase fragment")
    batch.add_argument("--affix", action="append", default=[], help="affix to combine")
    batch.add_argument("--year", action="append", type=int, default=[], help="year to combine")
    batch.add_argument("--json", action="store_true", help="emit JSON output")

    phrase = sub.add_parser("phrase", help="validate a recovery phrase")
    phrase.add_argument("phrase", help="recovery phrase words")
    phrase.add_argument("--wordlist", type=Path, default=None, help="optional wordlist file")
    phrase.add_argument("--json", action="store_true", help="emit JSON output")

    return parser


def _load_wordlist(path: Path | None) -> list[str] | None:
    if path is None:
        return None
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _print_report(report, as_json: bool) -> None:
    if as_json:
        payload = {
            "source": report.source,
            "kind": report.kind,
            "attempts": report.attempts,
            "matched": report.matched,
            "winner": report.winner,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    status = "MATCH" if report.matched else "no match"
    print(f"{report.source}: {status} after {report.attempts} attempt(s)")
    if report.winner is not None:
        print(f"  recovered passphrase: {report.winner}")


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "phrase":
        try:
            wordlist = _load_wordlist(args.wordlist)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        result = check_mnemonic(args.phrase, wordlist)
        if args.json:
            print(json.dumps(result.__dict__, indent=2, sort_keys=True))
        else:
            verdict = "valid" if result.valid_length and result.valid_checksum else "invalid"
            print(f"{verdict}: {result.reason} ({result.word_count} words)")
        return 0 if result.valid_length and result.valid_checksum else 1

    candidates = derive_candidates(args.base, affixes=args.affix, years=args.year)
    if args.command == "scan":
        try:
            report = scan_keystore(args.keystore, candidates)
        except KeystoreError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        _print_report(report, args.json)
        return 0 if report.matched else 1

    try:
        summary = scan_directory(args.directory, candidates)
    except KeystoreError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        payload = {
            "root": summary.root,
            "matched": summary.matched,
            "skipped": list(summary.skipped),
            "reports": [
                {
                    "source": report.source,
                    "matched": report.matched,
                    "winner": report.winner,
                    "attempts": report.attempts,
                }
                for report in summary.reports
            ],
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for report in summary.reports:
            _print_report(report, False)
        print(f"scanned {len(summary.reports)} keystore(s), {summary.matched} matched")
        if summary.skipped:
            print(f"skipped {len(summary.skipped)} unreadable file(s)")
    return 0 if summary.matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
