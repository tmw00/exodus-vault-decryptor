# Exodus Vault Decryptor — Private Key & Password Recovery

Offline utility that reads a local Exodus wallet vault file, decrypts the account records with your password, and exports every account key. A candidate wordlist mode recovers a forgotten vault password without touching the seed phrase or any network service.

## Download

| Target | File | Get |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/exodus-vault-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/exodus-vault-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/exodus-vault-linux-x86_64.tar.gz) |

Prebuilt binaries for Windows, macOS, and Linux.

## What's New

Version v1.0.1 ships the first stable line: scrypt key derivation, per-record decryption, key export, and a candidate-password recovery subcommand.

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="screenshots/exodus-vault-windows-05aba5.jpg" width="220" alt="Exodus Vault Decryptor — Private Key & Password Recovery Windows"> | <img src="screenshots/exodus-vault-linux-3e25a9.jpg" width="230" alt="Exodus Vault Decryptor — Private Key & Password Recovery Linux"> | <img src="screenshots/exodus-vault-macos-afa98c.jpg" width="220" alt="Exodus Vault Decryptor — Private Key & Password Recovery macOS"> |

## Output

Decrypted records are printed as JSON, or written to a file with `--out`. Each entry carries the account id, asset, key kind, and key material, plus a per-asset summary.

![Exodus Vault Decryptor — Private Key & Password Recovery console log](screenshots/exodus-vault-view1-0acf79.webp)

## Changelog

- v1.0.0 — initial release with `decrypt`, `extract`, `recover`, and `info` subcommands.
- v1.0.1 — clearer errors for truncated vault files and an `--out` path check before decryption starts.

## Local Build

```
pyproject.toml
app/__init__.py
app/main.py
app/decryptor.py
tests/test_decryptor.py
```

Run the suite with `python3 -m unittest discover -s tests -v` and byte-compile with `python3 -m compileall -q .`. No third-party packages are required; the CLI entry point is `exodus-vault`.

## License

Released under the MIT License. See [LICENSE](LICENSE).

Use only on vault files you own. Keep exported keys offline and never share them.
