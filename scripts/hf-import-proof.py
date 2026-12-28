#!/usr/bin/env python3
"""Prove the Hugging Face import path end to end (metadata only).

What this does, in order:
  1. GET https://huggingface.co/api/models/<owner/model>?blobs=true
     (same URL the CLI's `import hf:` command fetches) and prints the
     HTTP status, licence, pinned revision sha, and file list with
     LFS sha256 values.
  2. Refuses to continue unless the licence is in Freeharbour's
     permissive set (apache-2.0, mit, bsd, bsd-2-clause, bsd-3-clause,
     cc0, cc0-1.0) -- mirroring `permissive_licence` in cli/src/lib.rs.
  3. Unless --metadata-only: runs the real CLI in a throwaway
     FREEHARBOUR_HOME (init + `import hf:<owner/model>`), then reads
     back registry.json and checks the signed listing is there with
     https locators. Weights are never downloaded; the CLI import is
     metadata + locators only.

Default model: sentence-transformers/all-MiniLM-L6-v2 (apache-2.0).

Verified live from the build VM on 2026-12-28: the first API request
timed out after 20s with 0 bytes (curl exit 28, HTTP 000); an
immediate retry returned HTTP 200 in 0.56s (10,818 bytes). So egress
to huggingface.co works but is flaky -- a single timeout is not proof
of a block. This script retries the metadata fetch (default 3 tries).

Usage:
    scripts/hf-import-proof.py [--model owner/model] [--metadata-only]
                               [--cli PATH] [--retries N]

Exit status is non-zero on any failed check.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PERMISSIVE = {"apache-2.0", "mit", "bsd", "bsd-2-clause", "bsd-3-clause", "cc0", "cc0-1.0"}
DEFAULT_MODEL = "sentence-transformers/all-MiniLM-L6-v2"


def fetch_metadata(model: str, retries: int) -> dict:
    url = f"https://huggingface.co/api/models/{model}?blobs=true"
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        started = time.monotonic()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "freeharbour-hf-import-proof"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                body = resp.read()
                elapsed = time.monotonic() - started
                print(f"GET {url}")
                print(f"  attempt {attempt}: HTTP {resp.status}, {len(body)} bytes, {elapsed:.2f}s")
                return json.loads(body)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            elapsed = time.monotonic() - started
            print(f"GET {url}\n  attempt {attempt}: FAILED after {elapsed:.2f}s: {exc!r}")
            last_error = exc
            if attempt < retries:
                time.sleep(2 * attempt)
    raise SystemExit(f"HF metadata fetch failed after {retries} attempt(s): {last_error!r}")


def licence_of(api: dict) -> str:
    card = api.get("cardData") or {}
    if isinstance(card.get("license"), str):
        return card["license"]
    if isinstance(api.get("license"), str):
        return api["license"]
    for tag in api.get("tags") or []:
        if isinstance(tag, str) and tag.startswith("license:"):
            return tag.removeprefix("license:")
    return "unknown"


def check_metadata(model: str, api: dict) -> None:
    if api.get("error"):
        raise SystemExit(f"HF API error for {model}: {api['error']}")
    licence = licence_of(api)
    siblings = api.get("siblings") or []
    print(f"model:        {api.get('id', model)}")
    print(f"revision sha: {api.get('sha', '(none reported)')}")
    print(f"licence:      {licence}")
    print(f"pipeline_tag: {api.get('pipeline_tag')}")
    print(f"files:        {len(siblings)}")
    for sib in siblings:
        lfs = sib.get("lfs") or {}
        sha = lfs.get("sha256") or lfs.get("oid") or "(no LFS sha256; unverified on pull)"
        print(f"  {sib.get('rfilename')}  size={sib.get('size')}  sha256={sha}")
    if licence.strip().lower() not in PERMISSIVE:
        raise SystemExit(
            f"refusing: licence {licence!r} is not in the permissive set "
            f"{sorted(PERMISSIVE)}; mirroring needs a human licence decision"
        )
    if not siblings:
        raise SystemExit("refusing: HF API lists no files")


def run_cli_import(model: str, cli: Path) -> None:
    if not cli.is_file():
        raise SystemExit(
            f"CLI binary not found at {cli}; build it first: "
            "cargo build --release -p freeharbour-cli (or pass --cli / --metadata-only)"
        )
    with tempfile.TemporaryDirectory(prefix="freeharbour-hf-proof-") as tmp:
        env = {**os.environ, "FREEHARBOUR_HOME": tmp}
        for argv in (
            [str(cli), "init", "--name", "hf-import-proof"],
            [str(cli), "import", f"hf:{model}"],
            [str(cli), "search", model.split("/")[-1].lower()],
        ):
            print(f"$ FREEHARBOUR_HOME={tmp} {' '.join(argv)}")
            proc = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=120)
            print(proc.stdout, end="")
            if proc.returncode != 0:
                print(proc.stderr, file=sys.stderr, end="")
                raise SystemExit(f"CLI command failed ({proc.returncode}): {' '.join(argv)}")

        registry = json.loads((Path(tmp) / "registry.json").read_text())
        listings = registry.get("listings") or {}
        if len(listings) != 1:
            raise SystemExit(f"expected exactly 1 listing in registry.json, got {len(listings)}")
        (repo_id, listing), = listings.items()
        manifest = listing["manifest"]
        files = manifest["files"]
        locators = [loc for f in files for loc in f.get("locators", [])]
        print(f"registry readback: repo_id={repo_id} rev={listing['latest_rev']}")
        print(f"  licence={listing['card']['licence']} files={len(files)} "
              f"https locators={sum(1 for l in locators if l.get('type') == 'https')}")
        unverified = [f["path"] for f in files if not f.get("sha256")]
        if unverified:
            print(f"  note: {len(unverified)} non-LFS file(s) have no recorded sha256 "
                  f"(unverified on pull): {', '.join(unverified)}")
        if not listing.get("signature") or not manifest.get("signature"):
            raise SystemExit("listing/manifest signature missing in registry readback")
    print("HF import proof: OK (metadata + https locators only; no weights downloaded)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default=DEFAULT_MODEL, help="owner/model on Hugging Face")
    parser.add_argument("--metadata-only", action="store_true",
                        help="only fetch + licence-check HF metadata; do not run the CLI")
    parser.add_argument("--cli", type=Path, default=None, help="path to the freeharbour CLI binary")
    parser.add_argument("--retries", type=int, default=3)
    args = parser.parse_args()

    if "/" not in args.model:
        parser.error("--model must be owner/model")

    api = fetch_metadata(args.model, max(1, args.retries))
    check_metadata(args.model, api)
    if args.metadata_only:
        print("HF metadata proof: OK (--metadata-only; CLI import not run)")
        return 0

    cli = args.cli or (Path(__file__).resolve().parent.parent
                       / "target" / "release" / "freeharbour")
    run_cli_import(args.model, cli)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
