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
