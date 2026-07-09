"""Offline tooling for reading local Exodus wallet vault files."""

from app.decryptor import (
    VaultError,
    VaultFile,
    VaultRecord,
    decrypt_vault,
    derive_key,
    extract_keys,
    load_vault,
    recover_password,
)

__all__ = [
    "VaultError",
    "VaultFile",
    "VaultRecord",
    "decrypt_vault",
    "derive_key",
    "extract_keys",
    "load_vault",
    "recover_password",
]

__version__ = "1.0.0"
