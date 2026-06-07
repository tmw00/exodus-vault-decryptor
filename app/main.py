"""Command line interface for the Exodus vault decryptor."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence

from app.decryptor import (
    VaultError,
    decrypt_vault,
    extract_keys,
    load_vault,
    parse_candidates,
    recover_password,
    summarize,
