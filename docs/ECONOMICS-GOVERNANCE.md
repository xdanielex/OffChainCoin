# Economics and governance

- **No fees for the person spending.** A coin passes hand to hand
  without tolls; that is part of the simplicity.
- **Running costs are covered by issuance agreed among validators**
  under governance (signed proposals: join/exclude by majority,
  add coins by two-thirds), not by per-payment fees.
- **Distributed issuance, no founder privilege** (decided
  2026-12-22): an `add_coins` proposal states a *requested* amount,
  split in equal floor shares among **all active nodes**; the
  indivisible remainder is **not issued**. Example: requesting 10
  with 3 active nodes issues 9 total, 3 per node, 1 unissued — the
  remainder does not go to node 0 or the proposer, so no accumulated
  founder privilege can grow from rounding. Proposal, CLI output
  and notification email state requested vs issued vs unissued
  remainder explicitly. **Self-generated shares** (2026-12-23): the
  proposer creates only the draft and never generates seeds or sees
  another operator's seeds; each operator generates their own share
  locally, seals it to their registered payment public key and
  submits only signed fingerprints bound to draft/node/range/payment
  key. Voting opens only when all shares are prepared; missing,
  duplicate, conflicting or substituted shares cannot execute.
  Issuance is refused if any active node has no registered payment
  key.
- **Honest caveat:** issuance is dilution for coin holders. Before
  launch the rules must be fixed transparently: cap or issuance rate,
  voting majority, issuance cap/rate, and a hard block on
  self-issuance (the equal split and unissued remainder above are
  already fixed). With those rules written, "no fees" is defensible;
  without them it would be a hidden fee.
- **Decentralisation grows from use**: node 0 is the seed; other
  servers join one by one — communities, campuses, events, rural
  areas, merchants becoming validators — as real circulation grows,
  not machines idling for speculation.
- This coin is meant to live being spent among people, not traded on
  markets. Monetisation options under discussion: initial issuance,
  merchant/community validator services, research collaboration.
  No decision is taken yet; test coins have no value.
