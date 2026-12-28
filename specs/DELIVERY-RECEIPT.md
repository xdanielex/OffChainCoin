# Signed delivery receipt

## Threat

Offline file/QR payment race: recipient accepts a coin file or QR
offline, sender reclaims the reserved batch and Verify-rotates
first, recipient's later Verify is rejected and the recipient loses
if goods were already delivered. Whoever Verify-rotates first wins;
the registry cannot distinguish a delivered artifact from an
undelivered one.

## Rule

**Payment is final only after recipient Verify succeeds, or after
sender imports the recipient signed delivery receipt.** Until then
the recipient must not treat pending coins as final payment.

## Sender state

- Generating a QR (`OCCPQ3//batch//id//seed...`) or exporting a coin
  file deducts coins durably into a reserved batch before the
  artifact exists.
- Signed coin package `transfer-id.txt` equals the reserved batch id.
- Wallet persists outgoing metadata per batch: kind (`file`/`qr`),
  creation time, reclaim-not-before, SHA-512 of signed package (file)
  or QR payload, intended recipient payment fingerprint for sealed
  exports (empty for password/QR), state
  `prepared`/`awaiting-receipt`/`legacy`.
- A verified written payment file no longer auto-confirms delivery:
  batch stays reserved `awaiting-receipt`. Seal-to-self vault export
  is same-owner and confirms immediately after verified write.
- **Reclaim is blocked for 7 days** from batch creation, in UI and
  in `Wallet.reclaimFile/reclaimQr`. This gives the recipient time
  to Verify or return the receipt. After 7 days reclaim remains
  explicit/warned and goes only to pending + validator rotation.
- Reserved batches without metadata get first-seen metadata;
  their 7-day delay starts then, never retroactively.

## Receipt format

JSON file `offchaincoin-delivery-receipt.json`, format
`OCCPQ-DELIVERY-RECEIPT/1`, generated on recipient import of a
signed coin file or `OCCPQ3` QR (also on duplicate import, proving
the recipient holds the package). Node-issuance `coins.txt` and
legacy `OCCPQ1/OCCPQ2` QR have no batch binding and generate no
receipt.

Fields: batch, kind, `package_sha512`, `coin_ids_sha512`, count,
exact `coin_ids`, recipient payment fingerprint, recipient PQ
identity fingerprint, timestamp (epoch seconds), recipient PQ
sign public key and signature (base64url). **No seeds.**

Canonical signed message:

```text
OCCPQ-DELIVERY-RECEIPT/1|batch|kind|packageHash|coinIdsHash|count|idsCsv|recipientPaymentFp|recipientIdentityFp|timestamp
```

The payment key is a loop-KEM key and cannot sign; the recipient
PQ identity (Structured-Lattice-Sign) signs. For sealed exports the
sender additionally requires the receipt payment fingerprint to
equal the intended recipient. For password/QR exports the payment
fingerprint is a signed claim by that identity, not proof of KEM
secret-key possession.

Receipt size is dominated by PQ public key + signature
(~7.5 KB base64url) plus coin ids, so it is a file/share text, not
a readable QR. Recipient app keeps a private durable copy
(`last-delivery-receipt.json`) for re-save/share after exit.

## Sender import

Export Coin / Export QR screens offer **Import signed delivery
receipt**. Sender app verifies format, count/ids hash, identity
fingerprint, PQ signature, exact reserved batch, kind, exact coin
ids, package hash and intended recipient payment fingerprint when
known (legacy batches: batch + kind + ids), and timestamp sanity
(not >24 h future, not >24 h before batch creation). On success it
confirms delivery and removes the batch: reclaim is then
impossible for that batch in the sender app.

## Honest race limit

A receipt cannot undo a reclaim already executed before it returns.
Mitigations are the 7-day reclaim delay, recipient Verify, and the
finality rule above. A sender who waits 7 days, reclaims and
Verify-rotates before a still-offline recipient verifies can still
win the race; merchants must Verify or obtain sender receipt
confirmation before treating offline file/QR payment as final.
Bluetooth transfer is unaffected: signed ACK already confirms
delivery in-session and coins are valid immediately.

## Reclaim clock

Wall-clock time never unlocks reclaim: advancing the device clock
7 days was a bypass (offline USB delivery, sender reclaims after
reaching coverage). The wallet persists monotonic anchors
(`elapsedRealtime` accumulation + boot count; powered-off time is
not credited offline) and may use a PQ-signed validator timestamp
anchored before batch creation plus a later signed timestamp.
