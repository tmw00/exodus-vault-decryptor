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
