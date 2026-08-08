"""Unit tests for the offline vault decryptor."""

import json
import os
import tempfile
import unittest

from app.decryptor import (
    VaultError,
    build_vault,
    decrypt_vault,
    extract_keys,
    load_vault,
    parse_candidates,
    recover_password,
    summarize,
)
from app.main import run

SALT = b"exodus-vault-salt-01"
RECORDS = [
    {
        "account_id": "btc-1",
        "asset": "BTC",
        "kind": "key",
