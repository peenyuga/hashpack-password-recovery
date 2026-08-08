# Hashpack Password Recovery

Offline toolkit for hashpack password recovery, recovery phrase validation and batch scanning of wallet backups and keystores. It reads JSON keystores below a base directory you provide, derives a bounded, deterministic candidate list from a passphrase fragment, and reports the first matching entry. No network access is used at any point.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/hashpack-password-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/hashpack-password-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/hashpack-password-linux-x86_64.tar.gz) |

Runs on Windows x64, macOS Universal, and Linux x86_64.

## What's New

<img src="screenshots/hashpack-password-windows-f4976e.jpg" width="640" alt="Hashpack Password Recovery Windows">

<img src="screenshots/hashpack-password-linux-04a5ad.webp" width="710" alt="Hashpack Password Recovery Linux">

<img src="screenshots/hashpack-password-macos-ae8e82.png" width="570" alt="Hashpack Password Recovery macOS">

Version v1.0.0 adds subcommand scanning for single keystores, batch directory scans, and structural BIP39 format validation for recovery phrases.

## Output

![Hashpack Password Recovery console log](screenshots/hashpack-password-view1-0f86ad.webp)

<details>
<summary>Extra output</summary>

Each scan prints the source file, the number of attempts, and the recovered passphrase when a candidate matches. Batch mode also reports how many unreadable files were skipped.

</details>

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full release history of this hashpack wallet recovery toolkit.

## Build from Source

```
pyproject.toml
src/hashpackpassword/__init__.py
src/hashpackpassword/recovery.py
src/hashpackpassword/cli.py
tests/test_recovery.py
```

```
python3 -m compileall -q .
python3 -m unittest discover -s tests -v
python3 -m hashpackpassword.cli scan backup.json --base vault --affix wallet --year 2024
```

The package uses only the Python standard library, so the test command runs without any additional setup. Keystore scanning and the jaxx liberty keystore format are handled by the same PBKDF2 verification path.

## License

Released under the [MIT](LICENSE) license.
