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
        "value": "sample-btc-key-material",
        "label": "Bitcoin main",
    },
    {
        "account_id": "eth-1",
        "asset": "ETH",
        "kind": "key",
        "value": "sample-eth-key-material",
        "label": "Ethereum main",
    },
]


class VaultRoundTripTests(unittest.TestCase):
    def setUp(self):
        self.container = build_vault("correct-horse", RECORDS, SALT)
        self.tmpdir = tempfile.TemporaryDirectory()
