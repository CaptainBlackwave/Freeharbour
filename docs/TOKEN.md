# HARBOUR credits and token design

HARBOUR exists to solve one problem. Freenet evicts state nobody holds.
Models stay available only if somebody pins and seeds them. HARBOUR pays
the people who do that work.

This is a design document, not legal advice, and not an offer to sell
anything. Nothing here is for sale.

**Status (Dec 29, 2026):** HARBOUR is a tested ledger crate
(`credits/`) and nothing more. There is no credits contract, no
verifier service, no availability sampling, and no way for anyone to
earn or spend credits today. Everything below is the design intent for
when that loop exists. Launch copy must not say seeders earn credits
until they actually can.

## Earned first, not sold

- **No ICO. No presale. No fundraising sale.** The credit launches only
  when the utility is live.
- **Earned, when it launches.** Seeders and pinners would earn HARBOUR
  for verified storage and bandwidth actually served. Publishers and
  curators would earn it for catalogue work: importing, checking
  licences, maintaining lists. None of this is live yet.
- **Spent on real things.** Pinning and seeding fees, gateway Pro,
  featured listings, inference routing, model and dataset bounties —
  all future spend paths, none implemented.
- **No profit marketing.** No price talk, no listing promises, no yield
  language from the project. Ever.
- Fair distribution. Capped team allocation with long vesting. Published
  supply and published earning rules before launch.

The pinning market is the permanence market. A credit people earn by
keeping models alive fits the network it runs on. That is the whole idea.

## How earning is verified

Earning follows proof, not claims:

- A pinner commits to a manifest hash for a set period.
- The network samples availability. Random chunk challenges check that the
  pinner can actually serve the bytes it claims to hold.
- Bandwidth credit follows completed, hash verified pulls.
- Curator and publisher credit follows accepted catalogue work, judged by
  the default curator process in the open.

Exact rates are set at launch from real seeding costs. They are not set in
this document, because inventing numbers now would be marketing, not
design.

## Implementation path

The plan for v1 is signed credits inside Freenet contracts. That
contract does not exist yet; `credits/` is the pure ledger logic it
would wrap. Fast, no chain fees, no
bridge to secure. Balances and transfers are signed records with the same
merge discipline as every other contract.

Tokenizing on a public chain is a later step, only once usage is real and
counsel signs off. Incorporation or a foundation structure comes before
any token launch, not after.

## The Canadian securities note

CSA Staff Notice 46-308 (2018) is the reason for the earned first design.
Canadian regulators reviewed token offerings, including ones calling
themselves utility tokens, and found most of them were distributions of
securities: money in, a common enterprise, and an expectation of profit
from the efforts of others. Calling a token a utility token did not save
it.

Selling tokens to raise money to build the platform is the exact fact
pattern regulators flag. Consequences can include prospectus and
registration liability, rescission rights for buyers, enforcement, and
personal founder exposure, especially while unincorporated.

So the posture is:

1. Build the utility first. Credits work inside the product.
2. Distribute by earning, not by sale.
3. No marketing of profit, price, or listings.
4. Get a Canadian securities opinion before any sale, listing, or public
   chain token step. No exceptions, no launch first and ask later.

This design also happens to be better product. But the legal shape came
first, and it is not negotiable in this repo.

## What HARBOUR is not

- Not an investment. Not a share. No claim on revenue or assets.
- Not required to use Freeharbour. Publishing, searching, and pulling stay
  free. HARBOUR buys permanence and convenience, not permission.
- Not a governance token in v1. Curator lists are how governance works
  here. You pick whose list you trust.
