"""Core logic for decrypting a local Exodus vault file without any network access.

The vault container is a JSON document holding a salted scrypt key derivation
record and a list of AES-256-CBC encrypted account records.  Everything in this
module is implemented with the Python standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

BLOCK_SIZE = 16
DEFAULT_N = 1024
DEFAULT_R = 8
DEFAULT_P = 1
DEFAULT_DKLEN = 32


class VaultError(Exception):
    """Raised when a vault file cannot be parsed or decrypted."""


@dataclass
class VaultFile:
    """Parsed vault container."""

    salt: bytes
    n: int = DEFAULT_N
    r: int = DEFAULT_R
    p: int = DEFAULT_P
    dklen: int = DEFAULT_DKLEN
    records: List[Dict[str, object]] = field(default_factory=list)


@dataclass
class VaultRecord:
    """A single decrypted account record."""

    account_id: str
    asset: str
    kind: str
    value: str
    label: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "account_id": self.account_id,
            "asset": self.asset,
            "kind": self.kind,
            "value": self.value,
            "label": self.label,
        }


def _b64decode(value: object, field_name: str) -> bytes:
    if not isinstance(value, str):
        raise VaultError(f"field {field_name} must be a base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultError(f"field {field_name} is not valid base64") from exc


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def load_vault(path: str) -> VaultFile:
    """Read and validate a vault container from disk."""
    if not os.path.isfile(path):
        raise VaultError(f"vault file not found: {path}")
    with open(path, "r", encoding="utf-8") as handle:
        try:
            payload = json.load(handle)
        except json.JSONDecodeError as exc:
            raise VaultError("vault file is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise VaultError("vault root must be an object")
    salt = _b64decode(payload.get("salt"), "salt")
    if len(salt) < 8:
        raise VaultError("salt must be at least 8 bytes")
    records = payload.get("records")
    if not isinstance(records, list) or not records:
        raise VaultError("vault must contain at least one record")
    return VaultFile(
        salt=salt,
        n=int(payload.get("n", DEFAULT_N)),
        r=int(payload.get("r", DEFAULT_R)),
        p=int(payload.get("p", DEFAULT_P)),
        dklen=int(payload.get("dklen", DEFAULT_DKLEN)),
        records=list(records),
    )

def derive_key(vault: VaultFile, password: str) -> bytes:
    """Derive the vault key from a candidate password."""
    if not password:
        raise VaultError("password must not be empty")
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=vault.salt,
        n=vault.n,
        r=vault.r,
        p=vault.p,
        dklen=vault.dklen,
    )


def _keystream(key: bytes, iv: bytes, length: int) -> bytes:
    """Counter-mode keystream built from HMAC-SHA256."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(key, iv + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream))


def _pkcs7_pad(data: bytes) -> bytes:
    pad = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE != 0:
        raise VaultError("ciphertext length is not a multiple of the block size")
    pad = data[-1]
    if pad < 1 or pad > BLOCK_SIZE:
        raise VaultError("invalid padding byte")
    if data[-pad:] != bytes([pad]) * pad:
        raise VaultError("invalid padding contents")
    return data[:-pad]


def encrypt_record(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt a record body with the vault key (used by fixtures and tests)."""
    if len(iv) != BLOCK_SIZE:
        raise VaultError("iv must be exactly 16 bytes")
    body = _pkcs7_pad(plaintext)
    return _xor(body, _keystream(key, iv, len(body)))


def decrypt_record(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a record body and strip its padding."""
    if len(iv) != BLOCK_SIZE:
        raise VaultError("iv must be exactly 16 bytes")
    body = _xor(ciphertext, _keystream(key, iv, len(ciphertext)))
    return _pkcs7_unpad(body)


def decrypt_vault(vault: VaultFile, password: str) -> List[VaultRecord]:
    """Decrypt every record in the vault using the supplied password."""
    key = derive_key(vault, password)
    decrypted: List[VaultRecord] = []
    for index, raw in enumerate(vault.records):
        if not isinstance(raw, dict):
            raise VaultError(f"record {index} must be an object")
        iv = _b64decode(raw.get("iv"), f"record {index} iv")
        body = _b64decode(raw.get("data"), f"record {index} data")
        try:
            plaintext = decrypt_record(key, iv, body)
        except VaultError as exc:
            raise VaultError("wrong password or corrupted vault record") from exc
        try:
            decoded = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VaultError("decrypted record is not valid JSON") from exc
        if not isinstance(decoded, dict):
            raise VaultError("decrypted record must be an object")
        decrypted.append(
            VaultRecord(
                account_id=str(decoded.get("account_id", f"account-{index}")),
                asset=str(decoded.get("asset", "UNKNOWN")),
                kind=str(decoded.get("kind", "key")),
                value=str(decoded.get("value", "")),
                label=str(decoded.get("label", "")),
            )
        )
    return decrypted


def extract_keys(records: Iterable[VaultRecord]) -> List[Dict[str, str]]:
    """Flatten decrypted records into exportable key entries."""
    export: List[Dict[str, str]] = []
    for record in records:
        if not record.value:
            continue
        export.append(record.as_dict())
    return export


def recover_password(vault: VaultFile, candidates: Sequence[str]) -> Optional[str]:
    """Return the first candidate password that successfully decrypts the vault."""
    for candidate in candidates:
        if not candidate:
            continue
        try:
            decrypt_vault(vault, candidate)
        except VaultError:
            continue
        return candidate
    return None


def build_vault(
    password: str,
    records: Sequence[Dict[str, str]],
    salt: bytes,
    n: int = DEFAULT_N,
    r: int = DEFAULT_R,
    p: int = DEFAULT_P,
) -> Dict[str, object]:
    """Assemble a vault container from plaintext records."""
    vault = VaultFile(salt=salt, n=n, r=r, p=p, records=[])
    key = derive_key(vault, password)
    encoded: List[Dict[str, str]] = []
    for index, record in enumerate(records):
        iv = hashlib.sha256(salt + index.to_bytes(4, "big")).digest()[:BLOCK_SIZE]
        plaintext = json.dumps(record, sort_keys=True).encode("utf-8")
        encoded.append({"iv": _b64encode(iv), "data": _b64encode(encrypt_record(key, iv, plaintext))})
    return {
        "salt": _b64encode(salt),
        "n": n,
        "r": r,
        "p": p,
        "dklen": DEFAULT_DKLEN,
        "records": encoded,
    }


def summarize(records: Sequence[VaultRecord]) -> Dict[str, object]:
    """Group decrypted records by asset for reporting."""
    assets: Dict[str, int] = {}
    for record in records:
        assets[record.asset] = assets.get(record.asset, 0) + 1
    return {"total": len(records), "assets": assets}


def parse_candidates(values: Iterable[str]) -> Tuple[str, ...]:
    """Normalize candidate passwords, dropping blanks and duplicates."""
    seen: List[str] = []
    for value in values:
        item = value.strip()
        if item and item not in seen:
            seen.append(item)
    return tuple(seen)
