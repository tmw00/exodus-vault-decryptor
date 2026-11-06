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
        self.addCleanup(self.tmpdir.cleanup)
        self.path = os.path.join(self.tmpdir.name, "vault.json")
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(self.container, handle)

    def test_decrypt_and_extract_keys(self):
        vault = load_vault(self.path)
        records = decrypt_vault(vault, "correct-horse")
        self.assertEqual([r.asset for r in records], ["BTC", "ETH"])
        exported = extract_keys(records)
        self.assertEqual(exported[0]["value"], "sample-btc-key-material")
        self.assertEqual(summarize(records), {"total": 2, "assets": {"BTC": 1, "ETH": 1}})

    def test_wrong_password_is_rejected(self):
        vault = load_vault(self.path)
        with self.assertRaises(VaultError):
            decrypt_vault(vault, "wrong-guess")

    def test_recover_password_finds_candidate(self):
        vault = load_vault(self.path)
        candidates = parse_candidates(["", "wrong-guess", "correct-horse", "correct-horse"])
        self.assertEqual(candidates, ("wrong-guess", "correct-horse"))
        self.assertEqual(recover_password(vault, candidates), "correct-horse")
        self.assertIsNone(recover_password(vault, ["nope", "still-nope"]))

    def test_cli_recover_command(self):
        wordlist = os.path.join(self.tmpdir.name, "words.txt")
        with open(wordlist, "w", encoding="utf-8") as handle:
            handle.write("wrong-guess\ncorrect-horse\n")
        self.assertEqual(run(["recover", self.path, "--candidates", wordlist]), 0)


if __name__ == "__main__":
    unittest.main()
