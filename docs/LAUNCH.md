# Launch drafts

DRAFTS ONLY. Nothing here has been posted anywhere. Each draft needs
Christian's approval on the exact final text before it goes out. Dates,
links, model counts, and demo claims get checked against the real build
on launch day. If a claim is not true yet, it comes out.

Order: River first, then Show HN, then r/LocalLLaMA. Be present in the
room before launch day. A cold post from a stranger will land flat.

---

## Draft 1: River, Freenet Official room

Built the thing I thought Freenet was missing. A model hub.

It's called Freeharbour. Model cards and signed version manifests live in
Freenet contracts. The weights move peer to peer over iroh, with torrent
and HTTPS as fallback. Downloaders become seeders.

Seed catalogue is 37 small models to start. SmolLM2, Qwen small,
embeddings, Whisper, Kokoro. All Apache or MIT. Mirrored unmodified, with
licence and attribution kept, pinned revision, SHA-256 on every file.

Honest limits. Freenet state gets evicted if nobody holds it, so
availability follows demand and pinning. I'm running seed peers to start.
No Spaces inference in v1. No big models yet.

Try the share link, pull a model, tell me what breaks. If you run a peer
and want to pin the catalogue, that helps more than anything.

[share link]
[landing page]

---

## Draft 2: Show HN

Title: Show HN: Freeharbour, a model hub on Freenet that nobody can shut down

First comment:

I built a Hugging Face alternative on Freenet 1.0. It shipped Christmas
Day and there was no model hub on it. Now there is a start of one.

How it works. The registry, model cards, and signed version manifests are
Freenet contracts. Weights don't live in contracts. Contract state caps
at 50 MiB and unused state gets evicted, so pretending otherwise would be
lying to you. Bytes move over iroh-blobs first, BitTorrent v2 second,
HTTPS mirrors as fallback. The manifest is signed and lists SHA-256 for
every file, so any mirror is fine after the hash check. Downloaders
become seeders.

What's in it today. A CLI to init, push, search, pull, verify, and import
permissively licensed models. A seed catalogue of 37 small models.
SmolLM2 135M and 360M, Qwen2.5 0.5B and 1.5B, Qwen3 0.6B, MiniLM and BGE
embeddings, Whisper tiny and base, Kokoro TTS. Apache-2.0 and MIT only.
Unmodified files, licence and NOTICE kept, pinned revision. No Llama, no
community licences, no gated repos in the seed set.

Moderation without a delete button. Curator lists are signed contracts.
The default curator is removable. Tombstones and a hash blocklist hide
bad content for everyone who follows that curator. Nobody can erase a
contract from the whole network, and the docs say so instead of promising
deletion we can't do.

Credits, since someone will ask. Seeders earn HARBOUR for verified
storage and bandwidth. It's earned first and not sold. No ICO. I'm in
Canada and CSA Staff Notice 46-308 is clear about how token sales get
treated here. Utility first, counsel before anything else.

Limits, plainly. The network is small. There's no mobile client. Spaces
inference and datasets are cut from v1. Availability is not archival. If
nobody pins a model, it can fade. Pinning is the product.

Demo video is me publishing a model, shutting my gateway and seed peer
off on camera, and pulling the model anyway from other peers.

[landing page]
[repo]
[demo video]

Happy to answer anything. Especially the contract merge design and the
re-keying problem, because that one keeps me up.

---

## Draft 3: r/LocalLLaMA

Title: I built a model hub on Freenet so small models can't get delisted out from under us

Post:

Short version. Freeharbour is a model hub on Freenet 1.0. Cards and
signed manifests live in contracts. Weights move peer to peer. You pull
with a CLI, the hash gets checked against the signed manifest, and then
you're a seeder too.

What's seeded right now. 37 small models, all Apache-2.0 or MIT.

- SmolLM2 135M, 360M, 1.7B instruct
- Qwen2.5 0.5B and 1.5B instruct, Qwen2.5 Coder 1.5B, Qwen3 0.6B
- TinyLlama 1.1B chat
- MiniLM, BGE, E5, and Nomic embeddings, plus two rerankers
- Whisper tiny and base, Kokoro-82M for TTS
- ViT, ResNet-50, DETR, LAION CLIP, and the usual encoders

Mirrored unmodified. Licence and attribution kept. Pinned revision.
SHA-256 per file. Qwen 3B is not in there because that checkpoint is
research licence, and the rule is the rule.

Pull looks like this.

```
freeharbour search smollm2
freeharbour pull huggingfacetb/smollm2-360m-instruct
freeharbour verify huggingfacetb/smollm2-360m-instruct
```

Publish your own the same way. LoRAs and small models are the first
category I'm after. If you make those and HF discovery buries you, come
put them here too. It costs you one push.

What it isn't. Not a torrent index with a new coat of paint. Publishing,
identity, cards, and curator lists are native to Freenet. Not archival
either. If nobody seeds a model, it fades. I run seed peers now and
seeders earn credits for keeping models alive, but the honest answer is
availability follows demand.

Check the subreddit rules before posting this. If self promo needs a
different format, use that format.

[landing page]
[repo]

What small model do you pull over and over that should be in the seed set?
