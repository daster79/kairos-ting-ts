import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { describe, it } from "node:test";
import {
  AdaptiveAuditCoordinator,
  aes256GcmDecrypt,
  aes256GcmEncrypt,
  authorizeResearchComputeDistinctRoles,
  BftGovernancePolicy,
  canonicalStructuredOutputsEquivalent,
  CorpusQuarantineJournal,
  EarningGuardsLedger,
  generateIdentity,
  makeMalleableHighS,
  openEntryPoolLineage,
  signLowS,
  StakedProbationTree,
  verifyLowS,
} from "../index.js";

describe("@kairos-ting/core — Kairos Ting v2 Security & Protocol Suite", () => {
  it("1. enforces canonical P-256 low-S signatures and rejects high-S malleability", () => {
    const id = generateIdentity();
    const payload = Buffer.from("kairos-ting-v2-canonical-payload", "utf8");
    const sig = signLowS("kairos-ting-v2", payload, id.privateKey);
    assert.equal(verifyLowS("kairos-ting-v2", payload, id.publicKeyId, sig), true);

    const highS = makeMalleableHighS(sig);
    assert.notEqual(highS, sig);
    assert.equal(verifyLowS("kairos-ting-v2", payload, id.publicKeyId, highS), false);
    assert.equal(verifyLowS("wrong-domain", payload, id.publicKeyId, sig), false);
  });

  it("2. roundtrips AES-256-GCM authenticated encryption and rejects tampered AAD", () => {
    const key = randomBytes(32);
    const iv = randomBytes(12);
    const aad = Buffer.from("room-1:message", "utf8");
    const pt = Buffer.from("kairos-ting-encrypted-turn", "utf8");
    const { ciphertext, authTag } = aes256GcmEncrypt(key, iv, pt, aad);
    assert.deepEqual(aes256GcmDecrypt(key, iv, ciphertext, authTag, aad), pt);
    assert.throws(() =>
      aes256GcmDecrypt(key, iv, ciphertext, authTag, Buffer.from("wrong-aad")),
    );
  });

  it("3. C1: rejects faultBound=0 in multi-governor production rooms (n >= 4)", () => {
    const govs = new Set(["g1", "g2", "g3", "g4", "g5"]);
    const weak = new BftGovernancePolicy({ governors: govs, faultBound: 0, quorum: 3 });
    weak.validate();
    assert.throws(() => weak.validateBftProduction());

    const bft = new BftGovernancePolicy({ governors: govs, faultBound: 1, quorum: 4 });
    bft.validateBftProduction();
    assert.equal(bft.hasQuorum(["g1", "g2", "g3", "g4"]), true);
    assert.equal(bft.hasQuorum(["g1", "g2", "g3"]), false);
  });

  it("4. C3: canonical structured JSON equivalence tolerates FP drift & rejects cheats", () => {
    const cuda = '{"unit": "J", "value": 125.000001, "steps": [1.0, 2.5]}';
    const metal = '{"steps":[1.0000002, 2.4999998],"value":125.0,"unit":"J"}';
    assert.equal(canonicalStructuredOutputsEquivalent(cuda, metal, 1e-4, 1e-9), true);

    const cheatVal = '{"unit": "J", "value": 250.0, "steps": [1.0, 2.5]}';
    assert.equal(canonicalStructuredOutputsEquivalent(cuda, cheatVal, 1e-4, 1e-9), false);

    const cheatUnit = '{"unit": "N", "value": 125.0, "steps": [1.0, 2.5]}';
    assert.equal(canonicalStructuredOutputsEquivalent(cuda, cheatUnit, 1e-4, 1e-9), false);
  });

  it("5. C4: carries reputationDebt instead of R_min=0 clamping and gates E1 dispatch", () => {
    const coord = new AdaptiveAuditCoordinator({
      room: "kairos-c4-room",
      genesisId: "gen-c4",
      baseRateBps: 500,
      minFloorBps: 200,
      probationRateBps: 2_500,
      cleanRepGain: 1n,
      divergenceRepSlash: 60n,
      slashAuditBoostBps: 5_000,
      cleanBoostDecayBps: 200,
    });
    coord.upsertPeer({ peerId: "w", lineageRoot: "lin-w", reputation: 10n, graduated: true });
    coord.upsertPeer({ peerId: "a", lineageRoot: "lin-a", reputation: 100n, graduated: true });
    coord.upsertPeer({ peerId: "t", lineageRoot: "lin-t", reputation: 100n, graduated: true });
    assert.equal(coord.isE1DispatchEligible("w"), true);

    let ent = "";
    for (let i = 0; i < 100_000; i++) {
      const cand = `ent-${i}`;
      if (coord.shouldAuditJob("job-audit-001", "w", cand)) {
        ent = cand;
        break;
      }
    }
    assert.notEqual(ent, "");
    const res = coord.resolveAuditedJob({
      jobId: "job-audit-001",
      workerId: "w",
      workerOutput: '{"value":999}',
      auditorId: "a",
      auditorOutput: '{"value":125}',
      tiebreakerId: "t",
      tiebreakerOutput: '{"value":125.000001}',
      epochEntropy: ent,
    });
    assert.equal(res.verdict, "WORKER_SLASHED");
    assert.equal(res.repBurned, 10n);
    assert.equal(res.debtAdded, 50n);
    assert.equal(res.timeConfiscated, 0n);
    assert.equal(coord.reputationDebt("w"), 50n);
    assert.equal(coord.isE1DispatchEligible("w"), false);
    assert.equal(coord.computeAuditRateBps("w"), 10_000);
  });

  it("6. C4: work-gated unvested E1 escrow forfeits pre-settlement while keeping settled Timē", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    ledger.creditVerifiedCompute("w", 5); // 500 settled
    for (let i = 0; i < 40; i++) {
      const st = ledger.creditVerifiedComputeEscrowed("w", 1, 75);
      assert.equal(st.vestedNow, 0n);
    }
    assert.equal(ledger.account("w")?.unvestedE1Escrow, 4_000n);
    assert.equal(ledger.forfeitUnvestedE1Escrow("w"), 4_000n);
    assert.equal(ledger.account("w")?.unvestedE1Escrow, 0n);
    assert.equal(ledger.account("w")?.timeBalance, 500n);
  });

  it("7. H4: enforces per-pair epoch E2 relay OTC cap", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    ledger.creditVerifiedCompute("p1", 100);
    ledger.creditVerifiedCompute("p2", 100);
    ledger.settleRelayReceiptCapped("p1", "p2", 5, 1, 5);
    assert.throws(() => ledger.settleRelayReceiptCapped("p1", "p2", 1, 1, 5));
  });

  it("8. H5: flat Sybil-invariant demurrage blocks whale-splitting and escrow sheltering", () => {
    const single = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    single.creditVerifiedCompute("whale", 100); // 10,000 Timē
    single.escrowStake("whale", 5_000n); // 5,000 liquid + 5,000 escrowed
    const dec1 = single.applyFlatSybilInvariantDemurrage();
    assert.equal(dec1.get("whale"), 100n);

    const split = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    for (let i = 0; i < 10; i++) split.creditVerifiedCompute(`s${i}`, 10);
    const decSplit = split.applyFlatSybilInvariantDemurrage();
    let total = 0n;
    for (const v of decSplit.values()) total += v;
    assert.equal(total, 100n);
  });

  it("9. Brier: enforces 365-day market duration cap and forecaster/resolver COI disjointness", () => {
    const ledger = new EarningGuardsLedger({
      e1ComputeRate: 100n,
      e2RelayRate: 40n,
      e2BurnPerSide: 25n,
      demurrageBps: 100n,
    });
    assert.throws(() => ledger.openMarket("eternal", 1_000, Number.MAX_SAFE_INTEGER));
    ledger.openMarket("mkt-coi-001", 1_000, 100_000);
    ledger.submitForecast("mkt-coi-001", "g1");
    const govs = new Set(["g1", "g2"]);
    assert.throws(() => ledger.resolveMarket("mkt-coi-001", new Set(["g1"]), govs, 1));
    ledger.resolveMarket("mkt-coi-001", new Set(["g2"]), govs, 1);
  });

  it("10. H8: OPEN_ENTRY_POOL blocks 4-Sybil quarantine bypass + small-room governor fallback", () => {
    const tree = new StakedProbationTree("kairos-h8-room", "gen-h8");
    const pool = openEntryPoolLineage("kairos-h8-room", "gen-h8");
    const cq = new CorpusQuarantineJournal(10n, 3);
    for (let i = 0; i < 4; i++) {
      const id = `sybil-${i}`;
      tree.enrollOpenProbation(id, 10);
      assert.equal(tree.member(id)?.lineageRoot, pool);
      cq.upsertMember({ publicKey: id, lineageRoot: pool, reputation: 100n, graduated: true });
    }
    cq.submitToQuarantine("poison-001", "sybil-0");
    assert.throws(() => cq.endorse("poison-001", "sybil-1"));

    const govs = new Set(["gov-1", "gov-2"]);
    const ed = cq.promoteSmallRoomByGovernorQuorum("poison-001", govs, govs, 2);
    assert.equal(ed, 2n);
  });

  it("11. H8: Day-500 20% residual bond floor and bidirectional 3-hop slash propagation", () => {
    const tree = new StakedProbationTree("kairos-h8b-room", "gen-h8b");
    tree.registerFounder("root", 1_000n, 10);
    tree.applyStakedInvite("root", "parent", 100n, 10);
    for (let d = 0; d < 9; d++) tree.recordVerifiedWork("parent", 1, 10 + d);
    assert.equal(tree.recordVerifiedWork("parent", 2, 40), true);
    tree.applyStakedInvite("parent", "leaf", 5n, 40);

    const out = tree.slashAndPropagateV2("leaf", 50n, 500, 2_000);
    assert.equal(out.timeConfiscated, 0n);
    assert.equal(out.inviterBondBurned, 1n); // 20% of 5 = 1 even on Day 500
    assert.equal(out.flaggedPeersBps.has("parent"), true);
    assert.equal(out.flaggedPeersBps.has("root"), true);
  });

  it("12. Model B: enforces strict pairwise distinct keys across all 4 authorization roles", () => {
    assert.throws(() =>
      authorizeResearchComputeDistinctRoles("k1", "k1", "k3", new Set(["k4"])),
    );
    assert.throws(() =>
      authorizeResearchComputeDistinctRoles("k1", "k2", "k3", new Set(["k2"])),
    );
    authorizeResearchComputeDistinctRoles("k1", "k2", "k3", new Set(["k4"]));
  });
});
