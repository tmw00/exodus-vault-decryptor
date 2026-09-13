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
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exodus-vault",
        description="Decrypt a local Exodus vault file offline and export account keys.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    decrypt = sub.add_parser("decrypt", help="decrypt the vault with a known password")
    decrypt.add_argument("vault", help="path to the vault JSON file")
    decrypt.add_argument("--password", required=True, help="vault password")
    decrypt.add_argument("--out", help="write the JSON export to this file")

    extract = sub.add_parser("extract", help="export every account key from the vault")
    extract.add_argument("vault", help="path to the vault JSON file")
    extract.add_argument("--password", required=True, help="vault password")
    extract.add_argument("--out", help="write the JSON export to this file")

    recover = sub.add_parser("recover", help="try candidate passwords until one decrypts")
    recover.add_argument("vault", help="path to the vault JSON file")
    recover.add_argument("--candidates", required=True, help="path to a newline separated wordlist")

    info = sub.add_parser("info", help="show vault header metadata without decrypting")
    info.add_argument("vault", help="path to the vault JSON file")
    return parser


def _read_candidates(path: str) -> List[str]:
    if not os.path.isfile(path):
        raise VaultError(f"candidate file not found: {path}")
    with open(path, "r", encoding="utf-8") as handle:
        return [line.rstrip("\n") for line in handle]


def _emit(payload: object, out_path: Optional[str]) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print(f"wrote {out_path}")
        return
    print(text)


def run(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "info":
            vault = load_vault(args.vault)
            _emit(
                {
                    "salt_bytes": len(vault.salt),
                    "n": vault.n,
                    "r": vault.r,
                    "p": vault.p,
                    "dklen": vault.dklen,
                    "records": len(vault.records),
                },
                None,
            )
            return 0
        if args.command == "recover":
            vault = load_vault(args.vault)
            candidates = parse_candidates(_read_candidates(args.candidates))
            found = recover_password(vault, candidates)
            if found is None:
                print("no candidate password matched", file=sys.stderr)
                return 1
            print(found)
            return 0
        vault = load_vault(args.vault)
        records = decrypt_vault(vault, args.password)
        if args.command == "extract":
            payload = {"keys": extract_keys(records), "summary": summarize(records)}
        else:
            payload = {"records": [r.as_dict() for r in records], "summary": summarize(records)}
        _emit(payload, args.out)
        return 0
    except VaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
