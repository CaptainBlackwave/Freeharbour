# Moderation

Freeharbour has no global delete button. That is the point of building on
Freenet, and it is also the hard part. This document is how moderation
works without one. It is designed in from v1, because bolting it on later
is how projects get delisted from Atlas and gateways.

**Status (Dec 29, 2026):** curator verdicts (endorse / hide / flag) are
signed contract records, and the web UI now enforces the curators you
follow: hidden listings leave browse/search and are labelled on their
detail page, endorsed listings sort first, and you can toggle multiple
curators (the choice persists locally). The UI also honours hash
blocklist / tombstone fields when a curator state carries them. What
does **not** exist yet: a public gateway, an abuse-report flow, or
PoW-gated reporting. Do not open a public gateway until abuse intake
exists — see gateway duties below. The rest of this document is the
design those pieces must meet.

## The model: curator lists, not central removal

- **Curator lists are signed contracts.** A curator publishes per-repo
  verdicts (endorse / hide / flag, with reasons); blocklist/tombstone
  records are the design extension for known-bad hashes and removals.
  Anyone can run a curator. Users and gateways pick whose lists to apply.
- **The default curator is removable.** The project ships one so the first
  run is sane. It is a default, not a ruler. Remove it and the hub still
  works. Competing curators are a feature.
- **Tombstones, not erasure.** When a repo is hidden, the curator list
  carries a signed tombstone: repo id, manifest hash, reason code, date.
  Clients and gateways that follow that curator stop showing and serving
  it. The underlying contracts may still exist on peers that ignore the
  list. We say that plainly instead of promising deletion we cannot do.
- **Hash blocklist.** Known bad files are blocked by SHA-256. A gateway or
  client following the list refuses to fetch or serve those hashes even if
  a manifest points at them.
- **Proof of work gated reporting.** Reports cost a small proof of work.
  That keeps report spam expensive without needing accounts or identity
  checks. Ghost Keys may replace this in v2.

## What gets hidden

The default curator hides:

- Illegal content, full stop. See gateway duties below.
- Malware payloads and models that fail scanning. Signed manifests make
  this checkable. Safetensors and GGUF are the default formats.
- Licence fraud: community, non-commercial, or gated weights relabelled
  as permissive. The seed catalogue rules in `seed/README.md` are the
  standard.
- Spam, impersonation of publishers, and name squatting meant to deceive.
  Pretty names are claims. Curators decide which claim is real.

The default curator does not hide models for being unpopular, uncensored
within the law, or critical of anyone. Continuity is the product. The
line is legality, safety, and honesty, not taste.

## Gateway operator duties

A gateway is a hosted peer with a web front door. Whoever runs one is an
operator with real obligations. The project gateway, and anyone running a
public one, must have this in place before launch:

- **Canada: Mandatory Reporting Act.** Operators who become aware of
  child sexual exploitation material on their service must report it.
  In Canada that means reporting to Cybertip.ca, and preserving the
  relevant data for 21 days. This is not optional and it is not a
  community guideline. Abuse intake is mandatory infrastructure for any
  hosted gateway.
- A working abuse contact on the gateway site, monitored by a human.
- A delist process: report in, hash checked, tombstone and blocklist
  entry published to the gateway curator list, reporter answered.
- The gateway stops serving blocked hashes immediately, even while a
  wider curator decision is pending.
- Logs kept to the minimum needed for abuse handling and the legal
  preservation duty, and no more.

Other jurisdictions have their own duties. A gateway operator outside
Canada follows the law where they operate. The design gives every gateway
the same tools: tombstones, blocklists, and the ability to stop serving.

## Publisher side

- Publishers sign their manifests. A bad manifest is attributable.
- Cards must state licence and origin honestly. Mirrored models say
  mirrored, not affiliated, with attribution retained.
- A publisher can tombstone their own repo. Curators honour self
  tombstones by default. Copies already pulled stay pulled. That is the
  honest limit, stated up front.

## Appeals

A hidden publisher can appeal to the curator who hid them, in public,
with the manifest hash in question. Curators publish decisions and reason
codes. If a curator gets it wrong often, users switch curators. That exit
option is the accountability mechanism. It only works if switching is
easy, so client support for multiple curators is a v1 requirement, not a
nice to have.
