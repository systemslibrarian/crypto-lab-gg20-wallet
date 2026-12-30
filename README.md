# crypto-lab-gg20-wallet

## What It Is

GG20 Wallet demonstrates the GG20 threshold ECDSA protocol (Gennaro & Goldfeder, 2020), one of the protocols behind MPC custody wallets. Many of these wallets now use other threshold ECDSA protocols: Fireblocks names its own MPC-CMP, and its [BitForge page](https://www.fireblocks.com/bitforge) lists Coinbase WaaS and ZenGo with the Lindell 2017 two-party protocol. Threshold ECDSA allows t-of-n parties to jointly produce a standard ECDSA signature without any party ever holding the full private key. GG20 is significantly more complex than threshold Schnorr (FROST) because ECDSA's nonlinear nonce computation requires Paillier homomorphic encryption for joint computation. With all its proofs, the protocol provides security against malicious adversaries with identifiable abort.

This is a **faithful, runnable** 2-of-2 implementation — not a mock-up. It performs real secp256k1 arithmetic (`@noble/curves`), real Paillier homomorphic encryption (1024-bit modulus), real **MtA** (multiplicative-to-additive) share conversion, the two **Phase-5 consistency checks** (`Σ kᵢ·R = G` and `Σ σᵢ·R = X`) that abort a round before any `sᵢ` is released when a party used a different `γᵢ` and reports its points truthfully, and a real **zero-knowledge range proof** (the GG18/Lindell Σ-protocol) that demonstrably rejects the out-of-range value behind the MtA wraparound attack. The full private key `x = x₁ + x₂` and the full nonce `k = k₁ + k₂` are **never reconstructed** at any point: each party computes its own `sᵢ` locally and the signature is `s = s₁ + s₂`, verifiable as an ordinary secp256k1 signature. The core (`src/gg20.ts`) is covered by the unit suite (`npm test`) proving 25 random end-to-end signatures verify, MtA yields correct additive shares (including the step-through diagram's `mtaTrace` intermediates: α+β = a·b, and the homomorphic reply really decrypts to a·b+β′), the Phase-5 identities hold on honest runs and break under a cheating party, and the range proof accepts honest values while rejecting the selected near-N example and tampered proofs. Scaled down for the browser: Paillier key size, the Paillier–Blum modulus proof, the MtA discrete-log binding, the hash commitments to `Γᵢ` and `σᵢ`, and the ZK proofs that GG20 sends with the Phase-5 points (documented in Exhibits 4 and 7).

**On the abort verdict specifically:** it is derived from the two Phase-5 point identities computed over that run's own values, not from knowing whether the "malicious Party 2" toggle was set. Flip the toggle and the identities are what change; the banner follows them. An aborted round returns the failed checks and withholds both signature shares. A passing round produces a signature that the demo verifies separately. The checks detect a deviation only if the deviating party reports its Phase-5 points truthfully. The second checkbox shows the gap: Party 2 waits for Party 1's points and sends `G − k₁·R` and `X − σ₁·R`; both identities then hold, Party 1 releases `s₁`, and the signature does not verify. GG20 closes this gap with a zero-knowledge proof for each point. Attributing a deviation to a party requires the further proofs described in Exhibit 7.

## When to Use It

- Institutional crypto custody requiring no single point of key compromise
- Signing on secp256k1 chains (Bitcoin, Ethereum) without key assembly
- Consumer wallets with device + server 2-of-2 signing
- Any ECDSA application requiring threshold signing without on-chain multisig
- New protocols where Schnorr is available — use FROST instead (simpler, faster, no Paillier requirement)
- Non-secp256k1 curves where ECDSA is not required
- Applications where on-chain multisig is acceptable (simpler to implement, though reveals threshold policy)
- Do NOT use this for real custody — it is a scaled-down educational 2-of-2 demo, not an audited MPC custody system.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-gg20-wallet](https://systemslibrarian.github.io/crypto-lab-gg20-wallet/)**

A "Start here" 30-second guided path opens the page (with an inline **symbols key** glossing every Greek/algebraic term), followed by eight exhibits: why ECDSA threshold is harder than Schnorr threshold, Paillier homomorphic encryption as the core MPC primitive, GG20 distributed key generation with hash-commit-then-reveal, **faithful** threshold signing via MtA over Paillier — now with a **step-through MtA diagram** (a real, unit-tested conversion showing how a secret product a·b becomes two harmless additive shares α+β) and a **two-column party diagram** that places each signing value in the column of the party that holds it (so "no party holds the full key" is spatially obvious), plus a "malicious Party 2" toggle and a second one that fakes its Phase-5 points, a **Phase-5 panel** showing both consistency identities evaluated against the run's own values, and a 25-signature self-test — then security analysis, a **runnable zero-knowledge range proof** that catches the out-of-range/wraparound attack live (with all four verifier checks reported individually so you can see that only the range bound rejects the cheater), a walkthrough of the full identifiable-abort stack (what's implemented vs. described), and products that use threshold ECDSA, with the protocol each one is reported to use where that is known. Symbols are glossed inline throughout, and each exhibit includes a "What's real / what's simplified" disclosure.

## What Can Go Wrong

- **Omitting the zero-knowledge range proofs.** Several production GG18/GG20 libraries shipped without the required range/consistency proofs and were shown to leak or fully extract private key shares — the proofs are mandatory, not optional.
- **MtA wraparound / out-of-range inputs.** If a party feeds out-of-range values into the multiplicative-to-additive conversion, it can bias the result; the range proof exists specifically to reject this.
- **Weak Paillier parameters.** Too-small or improperly generated Paillier moduli (or a missing Paillier–Blum modulus proof) break the homomorphic step the protocol relies on.
- **Nonce / randomness failures.** As with all ECDSA, predictable or reused nonce contributions can expose key material; the threshold setting adds more places for randomness to go wrong.
- **Mishandling abort and blame.** Identifiable abort only helps if the implementation actually runs the type-5/7 blame phase; silently retrying after a malicious abort can mask an active attacker.

## Real-World Usage

- **Institutional MPC custody** — Fireblocks, Coinbase MPC, and ZenGo use threshold ECDSA, not necessarily GG20, so no operator ever holds a full signing key.
- **Consumer and enterprise wallets** split signing across a user device and a server in a 2-of-2 arrangement, removing a single device as a single point of compromise.
- **Exchange and treasury signing** on Bitcoin and Ethereum uses threshold ECDSA to avoid revealing the signing quorum on-chain (unlike script multisig).
- **secp256k1 blockchains generally** benefit because the output is an ordinary ECDSA signature, so no chain-side changes are needed.
- **PayPal/Curv and similar platforms** brought MPC-based key management into mainstream financial custody.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-gg20-wallet
cd crypto-lab-gg20-wallet
npm install
npm run dev
```

## Architecture

- `src/gg20.ts` — the DOM-free cryptographic core: Paillier (Miller–Rabin keygen, encrypt/decrypt), MtA share conversion, GG20 DKG and signing. This is the single source of truth, imported by both the UI and the tests.
- `src/main.ts` — the UI: rendering, state, and event wiring only.
- `test/gg20.test.ts` — Node built-in test runner suite exercising the same module the browser runs.

### Range-proof acceptance boundary

Honest inputs use `m ∈ [0,q)`. The implemented verifier checks `0 ≤ s1 ≤ q³`, challenge consistency and two equations; it does **not** certify that exact plaintext interval. The regression suite constructs an accepted transcript with `m=q`. Wider extraction claims require the assumptions of the [December 17, 2021 GG18 revision](https://eprint.iacr.org/2019/114), not merely the response check. [Alpha-Rays (December 14, 2021)](https://eprint.iacr.org/2021/1621) motivates careful proof/setup boundaries. Scaled-down auxiliary parameters and unwired signing-path proofs do not inherit a production security theorem.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **GG20 threshold-signing construction.** Rosario Gennaro, Steven Goldfeder. One Round Threshold ECDSA with Identifiable Abort. Cryptology ePrint Archive, Report 2020/540, 2020. [Official ePrint report](https://eprint.iacr.org/2020/540). The report defining the protocol named by this lab; the ePrint identifier is kept distinct from later protocols.
- **Paillier encryption construction.** Pascal Paillier. Public-Key Cryptosystems Based on Composite Degree Residuosity Classes. Advances in Cryptology — EUROCRYPT ’99, 1999, pp. 223-238. [doi:10.1007/3-540-48910-X_16](https://doi.org/10.1007/3-540-48910-X_16). The original EUROCRYPT 1999 publication for the homomorphic-encryption primitive named in the implementation.
- **Predecessor protocol (GG18).** Rosario Gennaro, Steven Goldfeder. Fast Multiparty Threshold ECDSA with Fast Trustless Setup. Proceedings of the 2018 ACM SIGSAC Conference on Computer and Communications Security (CCS ’18), 2018, pp. 1179-1194. [doi:10.1145/3243734.3243859](https://doi.org/10.1145/3243734.3243859). Threshold ECDSA for any t ≤ n with efficient dealerless key generation, proved secure against malicious adversaries with a dishonest majority: the GG18 design that Exhibits 5 and 8 say GG20 extends, and whose revised ePrint version Exhibit 6 links.
- **Key-extraction attacks on MPC wallets.** Nikolaos Makriyannis, Oren Yomtov, Arik Galansky. Practical Key-Extraction Attacks in Leading MPC Wallets. Proceedings of the 2024 ACM SIGSAC Conference on Computer and Communications Security (CCS ’24), 2024, pp. 3053-3064. [doi:10.1145/3658644.3670359](https://doi.org/10.1145/3658644.3670359). Four practical attacks in which a single corrupted party extracts the whole secret key during threshold-ECDSA signing in deployed MPC wallets, one of them from a single signature, with proof-of-concept code: what a cheating signer like Party 2 in Exhibit 4 can reach in real implementations.
- **Identifiable-abort successor (CGGMP).** Ran Canetti, Rosario Gennaro, Steven Goldfeder, Nikolaos Makriyannis, Udi Peled. UC Non-Interactive, Proactive, Threshold ECDSA with Identifiable Aborts. Proceedings of the 2020 ACM SIGSAC Conference on Computer and Communications Security (CCS ’20), 2020, pp. 1769-1787. [doi:10.1145/3372297.3423367](https://doi.org/10.1145/3372297.3423367). Builds on GG18 and Lindell–Nof to give threshold ECDSA in which only the last round needs the message, with proactive key refresh and identification of the corrupted party when signing fails: the attribution that Exhibit 7 says GG20 needs further proofs for, and the CGGMP line in Exhibit 8.
- **Survey of threshold ECDSA.** Jean-Philippe Aumasson, Adrian Hamelink, Omer Shlomovits. A Survey of ECDSA Threshold Signing. Cryptology ePrint Archive, Report 2020/1390, 2020. [Official ePrint report](https://eprint.iacr.org/2020/1390). A survey of threshold ECDSA signing, the protocol family to which GG18, GG20 and the CGGMP line of Exhibit 8 belong.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [FROST Threshold](https://systemslibrarian.github.io/crypto-lab-frost-threshold/)
- [Paillier Gate](https://systemslibrarian.github.io/crypto-lab-paillier-gate/)
- [VSS Gate](https://systemslibrarian.github.io/crypto-lab-vss-gate/)
- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [Threshold ML-DSA](https://systemslibrarian.github.io/crypto-lab-threshold-mldsa/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
