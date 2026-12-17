# `@kairos-ting/core`

Zero-dependency TypeScript / npm implementation of the **Kairos Ting v2** protocol (standalone — contains **only** the Kairos Ting system; no SwarmTube and no IQI modules).

## Included Modules
- **Cryptography (`src/crypto.ts`):** Node.js OpenSSL NIST P-256 ECDSA with strict canonical 64-byte IEEE P1363 base64url encoding, low-S enforcement (`s <= n/2`) rejecting high-S malleability, domain-separated SHA-256, and AES-256-GCM.
- **BFT Governance (`src/governance.ts`):** True BFT room quorum rules (`n > 3f`, `2q > n + f`, `q <= n - f`) and `validateBftProduction()` forbidding `faultBound === 0` when `n >= 4`.
- **Adaptive Audit (`src/audit.ts`):** Persistent `reputationDebt` (closing the `R_min = 0` cheater EV loophole), 100% audit rate while in debt, E1 dispatch eligibility gate, deterministic epoch-entropy audit sampling, and `canonicalStructuredOutputsEquivalent(lhs, rhs, rtol, atol)` for floating-point-tolerant structured output comparison.
- **Staked Probation (`src/probation.ts`):** Shared room `OPEN_ENTRY_POOL` lineage (closing 4-Sybil quarantine/audit bypass), 3-condition graduation, Day-365+ permanent residual bond floor (`20%`), and bidirectional 3-hop ancestor + descendant slash propagation.
- **Corpus Quarantine (`src/quarantine.ts`):** Multi-lineage (`>= 3` disjoint non-contributor lineages) endorsement gating plus small-room Axios governor-quorum promotion fallback.
- **Earning Guards, Demurrage, Brier & Model B (`src/ledger.ts`):** Work-gated unvested E1 escrow (never confiscating settled Timē), per-pair epoch E2 relay caps, flat Sybil-invariant demurrage covering `timeBalance + escrowedTime`, 365-day Brier market duration cap + forecaster/resolver COI disjointness, and Model B strict 4-role distinct-key authorization.

## Usage
```bash
npm install
npm run build
npm test
npm run bench
npm pack --dry-run
```
