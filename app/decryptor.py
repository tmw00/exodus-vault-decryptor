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

