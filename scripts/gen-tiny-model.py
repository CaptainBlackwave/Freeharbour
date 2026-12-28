#!/usr/bin/env python3
"""Deterministically (re)generate examples/tiny-model/model.safetensors.

The file is NOT a real safetensors weights file and must never be loaded
as a model. It is labelled demo placeholder bytes, exactly:

    b"FREEHARBOUR DEMO PLACEHOLDER - NOT REAL WEIGHTS - DO NOT LOAD AS A MODEL\\n"
    + bytes(range(256)) * 4

That is 73 + 1024 = 1097 bytes, sha256
204d75714a5315c4276b7a3abbf617632d0a7a73e6dc8f205d813bf742d066fe
(byte-identical to the committed example; verified 2026-12-28).

Usage:
    scripts/gen-tiny-model.py [OUTPUT]   # default: examples/tiny-model/model.safetensors
    scripts/gen-tiny-model.py --check [PATH]  # compare only, write nothing

Exit status is non-zero if --check finds different bytes.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

HEADER = b"FREEHARBOUR DEMO PLACEHOLDER - NOT REAL WEIGHTS - DO NOT LOAD AS A MODEL\n"
PAYLOAD = HEADER + bytes(range(256)) * 4
EXPECTED_SHA256 = "204d75714a5315c4276b7a3abbf617632d0a7a73e6dc8f205d813bf742d066fe"


def main(argv: list[str]) -> int:
    check = False
    args = []
    for arg in argv:
        if arg == "--check":
            check = True
        elif arg in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            args.append(arg)
    if len(args) > 1:
        print("usage: gen-tiny-model.py [--check] [OUTPUT]", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    out = Path(args[0]) if args else repo_root / "examples" / "tiny-model" / "model.safetensors"

    digest = hashlib.sha256(PAYLOAD).hexdigest()
    assert digest == EXPECTED_SHA256, digest  # generator self-check

    if check:
        try:
            existing = out.read_bytes()
        except OSError as exc:
            print(f"check FAILED: cannot read {out}: {exc}", file=sys.stderr)
            return 1
        existing_digest = hashlib.sha256(existing).hexdigest()
        if existing != PAYLOAD:
            print(
                f"check FAILED: {out} is {len(existing)} bytes sha256={existing_digest}, "
                f"expected {len(PAYLOAD)} bytes sha256={digest}",
                file=sys.stderr,
            )
            return 1
        print(f"check ok: {out} ({len(PAYLOAD)} bytes, sha256={digest})")
        return 0

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(PAYLOAD)
    print(f"wrote {out} ({len(PAYLOAD)} bytes, sha256={digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
