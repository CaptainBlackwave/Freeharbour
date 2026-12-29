# Seed catalogue

`catalogue.json` is the launch seed list for Freeharbour. 37 small models.
All permissively licensed. Apache-2.0 or MIT in this cut. BSD and CC0 are
allowed by policy but none made the first list.

The point is continuity, not completeness. These are models people actually
download every day. If they live on Freeharbour, a delisting or a gate
elsewhere does not erase them.

## Mirroring rules. No exceptions.

1. **Permissive licences only.** Apache-2.0, MIT, BSD, CC0.
   No Llama or other community licences. No OpenRAIL. No non-commercial.
   No gated models. No `license: other` unless a human reads the full text
   and it turns out to be one of the licences above.
2. **Unmodified files.** Mirror byte for byte. No re-quantizing, no format
   conversion, no trimmed repos in the seed set. A converted file is a
   derivative and a new licence question. Seed mirrors stay clean.
3. **Licence, attribution, NOTICE.** The licence text ships with the model.
   Copyright and attribution notices stay. If the upstream repo has a
   NOTICE file, it ships too. The card names the original author, the
   origin URL, and says plainly: mirrored, not affiliated.
4. **Pinned revision.** Import at a specific upstream commit hash, never
   at a moving branch. The manifest records that hash.
5. **SHA-256 per file.** Every file in the manifest carries its hash.
   A pull that does not match the hash fails. No silent trust in mirrors.
6. **Licence is per checkpoint, not per family.** Qwen2.5-0.5B and 1.5B are
   Apache-2.0. Qwen2.5-3B is a research licence. Same family, different
   terms. Check the exact repo every time.
7. **Unverified means stop.** Entries with `"licence_verified": false`
   carry a note explaining the conflict. Do not mirror them until the
   importer reads the card and LICENSE at the pinned revision and resolves
   it. Right now that is the four Whisper entries: upstream Whisper is MIT,
   HF metadata checked 2026-12-29 says Apache-2.0 (not gated). Both are
   permissive, but which notice ships is a human call: retain both notices
   and keep the entries skipped until it is settled.

Excluded on purpose, as examples of the rule working:

- `openai/clip-vit-base-patch32`. The HF repo declares no licence at all.
  The catalogue uses the LAION CLIP checkpoint instead, which is MIT.
- `Salesforce/blip-image-captioning-base`. Card says BSD-3-Clause and also
  says research purposes only. That conflict keeps it out until resolved.
- Every Llama, Gemma, and Qwen 3B checkpoint. Community or research terms.

## Importing

The CLI does the work. One model at a time, on purpose. This is curation,
not scraping.

```sh
freeharbour import hf:HuggingFaceTB/SmolLM2-135M-Instruct
freeharbour import hf:sentence-transformers/all-MiniLM-L6-v2
freeharbour import hf:hexgrad/Kokoro-82M
```

What import must do before anything is published:

1. Resolve the upstream repo to a pinned revision hash.
2. Read the model card licence field and the LICENSE file at that revision.
   Refuse if the licence is not on the allow list. Refuse if gated.
3. Download unmodified. Record SHA-256 and size per file.
4. Build the manifest: files, hashes, locators, licence, attribution,
   origin URL, pinned revision.
5. Sign the manifest and publish the repo contract plus a registry entry.
6. Seed the bytes. Announce locators: iroh-blobs first, BitTorrent v2
   export second, HTTPS origin as fallback.

Import the whole catalogue by walking the list. There is no bulk scrape
mode and there should not be one.

```sh
freeharbour import --catalogue seed/catalogue.json --tier core --dry-run
freeharbour import --catalogue seed/catalogue.json --tier core
freeharbour import --catalogue seed/catalogue.json --tier core --network
```

Catalogue import is metadata/listings only: it checks each entry's
pinned `revision` and licence against live HF metadata, refuses gated
or licence-mismatched entries, hashes small non-LFS files under a cap,
and fails loudly on unhashed files. Model weights are never downloaded
by import; seeding bytes is a separate, deliberate step
(`push --seed` / `seed`). Entries with `"licence_verified": false`
(the four Whisper models) are flagged and skipped until resolved.

`core` is the launch set. `optional-large` entries are over roughly 3 GB.
Mirror their metadata always. Seed their bytes when disk allows.

## Adding a model to the catalogue

Open a pull request against `catalogue.json`. Include the licence evidence
you checked and the date you checked it. Small and permissive beats big
and famous. If the licence takes a lawyer to explain, it does not belong
in the seed set. It can still be published by its author on Freeharbour.
The seed set is just the part we vouch for.
