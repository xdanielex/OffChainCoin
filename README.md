# OffChainCoin: Offline Digital Cash with Quantum-Resistant Identity, Batch Signatures and Key Encapsulation

*Offline digital cash, no blockchain — built to resist quantum
computers: identity and confidentiality rest on two different
quantum-hard problems, not on RSA or elliptic curves.*

OffChainCoin is digital cash that lives in the pocket. Coins move hand
to hand, offline, from phone to phone by Bluetooth, QR code or file —
the file can travel by e-mail, messaging, USB stick or printed sheet,
reusing infrastructure that already exists. There is **no blockchain**
and no global ledger consulted at every payment. A validator node is
contacted only when coins come back online to be redeemed/verified:
the validators check each coin's fingerprint, rotate its seed and sign
a receipt. The old seed dies at redemption, so a copied coin cannot be
redeemed twice.

No addresses to copy, no network to choose, no seed phrase for
everyday use, and **no fees for the person spending**. The coin is
meant to be spent among people, not traded on markets.

> **Status, honestly:** this is a complete, field-tested test system
> (Android wallet v42, one live validator, a few thousand test coins),
> not a launched currency. The cryptographic primitives are
> **unaudited**, test coins have **no monetary value and no promise of
> value**, and production value transfer must wait for an independent
> external audit and written issuance rules. The honest limits below
> are part of the design, not fine print.

> **Licence:** © Daniele Rufo, source-available for testing — see
> [LICENSE](LICENSE). You may read, compile and run the wallet and a
> validator node for non-commercial testing and request admission to
> the test network. Commercial use and redistribution are not
> permitted without written permission. This is not an open-source
> licence; the native primitive sources are not published.

## What is in this repository

| Path | Contents |
|---|---|
| `android-app/` | Android wallet source (Kotlin), unit tests, JNI bridge |
| `node/` | Validator node source (Python), installer, tests, deploy examples |
| `specs/` | Protocol specifications: Bluetooth, delivery receipt, online quorum/governance, PQ design |
| `docs/` | Architecture, economics/governance, security and limits, node install, paper PDF |
| `include/offchaincoin_pq.h` | Stable C API of the native cryptographic library |
| `native/` | **Compiled** native libraries (Android arm64/x86_64, Linux x86_64), stripped, with SHA-256 sums |
| `tools/` | Helper to decode the base64-encoded binary assets |

The native implementation sources of the two cryptographic primitives
— the Structured-Lattice-Sign signature and the loop KEM — are **not
published here**. They are withheld pending independent audit and a
disclosure decision by the author; only the compiled libraries and
the C API header are included. Everything else — wallet, node,
protocol, governance — is readable source.

## The wallet

<p>
  <img src="docs/images/home.svg" width="180" alt="Wallet home">
  <img src="docs/images/bluetooth-send.svg" width="180" alt="Bluetooth send">
  <img src="docs/images/bluetooth-receive.svg" width="180" alt="Bluetooth receive">
  <img src="docs/images/export-coin.svg" width="180" alt="Export coin">
  <img src="docs/images/payment-key.svg" width="180" alt="Payment key">
</p>

## How it works, briefly

- A coin is a bearer secret held by the wallet. Offline, the coin
  itself moves; no server is consulted and no register grows.
- The register exists only at redemption. Validators store coin
  **id + fingerprint**, never seeds. On Verify, the wallet proves it
  holds the secret behind the fingerprint and registers a fresh one;
  the old fingerprint is dead from that moment. Double spending is
  decided at redemption, like a banknote presented twice at the bank:
  the first valid redemption wins.
- **Bluetooth** transfers deliver already-valid coins, sealed to the
  receiving phone, with mutual hardware attestation; no Verify is
  needed afterwards. Coins are reserved before transmission.
- **QR codes** are an unsigned bearer instrument for small amounts,
  by design. **Export Coin files** can be sealed to a contact's
  payment key, sealed to your own vault, or password-encrypted;
  exporting deducts immediately, a signed delivery receipt removes
  reclaim, and reclaim is blocked for seven days.
- The wallet state is anchored in the phone's hardware keystore
  (StrongBox/TEE): a hash of the coin state plus a monotonic counter,
  checked at every startup. Restoring an old database backup after
  spending fails closed instead of resurrecting spent coins.
- Identity/signature and transfer confidentiality rest on **two
  different quantum-hard problems**, so an attacker would have to
  break both. The security level is modulable. Neither primitive has
  been independently audited yet, and the loop KEM is not claimed to
  be a standardised post-quantum algorithm.

## Install the wallet (test system)

The signed release APK is published as a GitHub Release asset of this
repository. Use that APK to test on the live network: hardware
attestation pins the official signing certificate, so a wallet you
compile yourself from source, signed with a debug or personal key,
cannot pass attestation on the live validators — it can only run
against your own node. Treat the APK as a test build: check its
SHA-256 against the value published with it, install it over the
previous version without uninstalling (uninstalling deletes the
wallet and its hardware anchor), and expect test coins with no
monetary value.

Phones without a usable TEE/StrongBox cannot take part in Bluetooth
transfers; that exclusion is a deliberate security feature.

## Bootstrap nodes

The live network starts from these bootstrap validators. At launch
there is exactly one; the table grows as new validators are admitted
by governance. The wallet pins the genesis node and then follows the
PQ-signed `/servers` table, so this list is for humans and candidate
operators, not a trust shortcut.

| Node | Bootstrap URL | Identity fingerprint | Operator | Status |
|---|---|---|---|---|
| node0 (genesis) | https://offchaincoin-node0.duckdns.org | `a29372c93c6e8da15f3947a7f748cb57` | Daniele Rufo | live |

## Run a validator node and ask for admission

Requirements: a small Linux VPS (Ubuntu/Debian, x86_64 for the
prebuilt native library), a public HTTPS address (reverse proxy in
front; the node itself binds localhost only).

```bash
git clone <this-repository>
cd OffChainCoin/node
sudo bash install.sh --node-name <your-node-name> \
  --public-url https://<your-node-domain> \
  --bootstrap-url https://offchaincoin-node0.duckdns.org
curl http://127.0.0.1:8790/health
```

The installer creates your node identity and admin token locally
(chmod 600, back them up encrypted, never commit them) and installs
the prebuilt native library from `../native/linux-x86_64/` — verify it
against `../native/SHA256SUMS.txt` first. Put nginx/Caddy with a valid
certificate in front (see `node/deploy/nginx.conf.example` and
[docs/NODE-INSTALL.md](docs/NODE-INSTALL.md)); do not expose the node
port directly.

Admission is by governance, not by installing: existing validators
vote on join/exclusion proposals by **simple majority**, new-coin
issuance needs a **two-thirds** majority, and there is no immune
node — the genesis node can be excluded like any other. An accepted
node receives **1,000 test coins on first acceptance only** (a rejoin
receives 0), sealed to the operator's payment key. Issuance is split
equally among active nodes and the indivisible remainder is not
issued. Before any real launch, an issuance cap and anti-self-issuance
rules must be fixed transparently, because issuance is dilution borne
by holders; node running costs are covered by agreed issuance, never
by spender fees.

## Honest limits

- **Unaudited primitives.** The signature and the loop KEM are
  original constructions without independent audit or standardisation.
  Do not store real value in this system yet.
- **Native sources withheld.** You can read the wallet, node and
  protocol, but the cryptographic core is a compiled library until
  audit and disclosure decisions are made.
- **One live validator today.** Governance is implemented and tested
  with several nodes, but the live network currently runs a single
  validator; that is a stage, not the target.
- **QR is bearer.** Whoever holds a QR coin file can redeem it first;
  use it for small amounts, Bluetooth or sealed files for the rest.
- **Attestation roots.** The wallet pins Google's current attestation
  roots; root rotation must be followed, revocation cannot be checked
  offline, and phones without hardware attestation are excluded.
- **No value promise.** Test coins are not an investment, are not
  redeemable for money, and may be revoked/replaced by governance
  after incidents, as already happened once during testing with the
  total supply unchanged.

## Documents

- [Paper (PDF)](docs/offchaincoin-zenodo-paper-2026-12-25.pdf) —
  state-of-the-art snapshot, lack of audit stated. Published on
  Zenodo: DOI [10.5281/zenodo.25744600](https://doi.org/10.5281/zenodo.25744600).
- [Architecture](docs/ARCHITECTURE.md) ·
  [Economics and governance](docs/ECONOMICS-GOVERNANCE.md) ·
  [Security and limits](docs/SECURITY-AND-LIMITS.md) ·
  [Node install](docs/NODE-INSTALL.md)
- [Bluetooth protocol](specs/BLUETOOTH-PROTOCOL.md) ·
  [Delivery receipt](specs/DELIVERY-RECEIPT.md) ·
  [Online quorum and governance](specs/ONLINE-QUORUM-GOVERNANCE.md) ·
  [PQ design](specs/PQ-DESIGN.md)

## Author

Daniele Rufo, independent developer. OffChainCoin is not a company
product and not a project for sale; it is an attempt to make digital
cash that is spent among people, offline, without a blockchain —
and to have it judged on working code, field tests and an honest
audit, in that order.
