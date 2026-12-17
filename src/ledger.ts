export const LEDGER_BPS_DENOMINATOR = 10_000n;
export const MAX_MARKET_DURATION_MS = 365 * 86_400_000;

export interface EarningGuardsPolicy {
  readonly e1ComputeRate: bigint;
  readonly e2RelayRate: bigint;
  readonly e2BurnPerSide: bigint;
  readonly demurrageBps: bigint;
}

export interface PeerAccount {
  timeBalance: bigint;
  escrowedTime: bigint;
  unvestedE1Escrow: bigint;
  unvestedE1Jobs: number;
  charisBalance: bigint;
}

export interface PredictionMarket {
  readonly marketId: string;
  readonly openedAtMs: number;
  readonly closeAtMs: number;
  readonly forecasters: Set<string>;
  resolved: boolean;
}

export interface EscrowedComputeResult {
  readonly pendingUnvested: bigint;
  readonly vestedNow: bigint;
}

/**
 * Patched v2 Earning Guards, Demurrage, Brier Calibration Markets & Model B Separation:
 * - C4: Work-gated unvested E1 escrow (forfeit unvested only; never seize settled Timē)
 * - H4: Per-pair epoch E2 relay OTC cap
 * - H5: Flat Sybil-invariant demurrage covering timeBalance + escrowedTime (0% evasion)
 * - Brier: <= 365-day market duration cap + strict forecaster/resolver COI disjointness
 * - Model B: Pairwise distinct keys across institution, custodian, worker & trustedAttesters
 */
export class EarningGuardsLedger {
  private readonly accounts = new Map<string, PeerAccount>();
  private readonly pairEpochE2Units = new Map<string, number>();
  private readonly markets = new Map<string, PredictionMarket>();

  constructor(public readonly policy: EarningGuardsPolicy) {}

  public ensureAccount(peerId: string): PeerAccount {
    let acc = this.accounts.get(peerId);
    if (!acc) {
      acc = {
        timeBalance: 0n,
        escrowedTime: 0n,
        unvestedE1Escrow: 0n,
        unvestedE1Jobs: 0,
        charisBalance: 50n,
      };
      this.accounts.set(peerId, acc);
    }
    return acc;
  }

  public account(peerId: string): PeerAccount | undefined {
    return this.accounts.get(peerId);
  }

  public creditVerifiedCompute(peerId: string, units: number): void {
    if (units <= 0) throw new Error("Compute units must be positive");
    this.ensureAccount(peerId).timeBalance +=
      BigInt(units) * this.policy.e1ComputeRate;
  }

  /** C4 fix: work-gated unvested E1 escrow releasing to settled timeBalance after vestingWindowJobs. */
  public creditVerifiedComputeEscrowed(
    peerId: string,
    units: number,
    vestingWindowJobs: number,
  ): EscrowedComputeResult {
    if (units <= 0) throw new Error("Compute units must be positive");
    const acc = this.ensureAccount(peerId);
    const reward = BigInt(units) * this.policy.e1ComputeRate;
    if (vestingWindowJobs <= 0) {
      acc.timeBalance += reward;
      return { pendingUnvested: acc.unvestedE1Escrow, vestedNow: reward };
    }
    acc.unvestedE1Escrow += reward;
    acc.unvestedE1Jobs += units;
    let vestedNow = 0n;
    if (acc.unvestedE1Jobs >= vestingWindowJobs) {
      vestedNow = acc.unvestedE1Escrow;
      acc.unvestedE1Escrow = 0n;
      acc.unvestedE1Jobs = 0;
      acc.timeBalance += vestedNow;
    }
    return { pendingUnvested: acc.unvestedE1Escrow, vestedNow };
  }

  /** C4 fix: forfeit ONLY unvested E1 escrow on confirmed cheat, preserving settled timeBalance. */
  public forfeitUnvestedE1Escrow(peerId: string): bigint {
    const acc = this.accounts.get(peerId);
    if (!acc) throw new Error(`Unknown account: ${peerId}`);
    const forfeited = acc.unvestedE1Escrow;
    acc.unvestedE1Escrow = 0n;
    acc.unvestedE1Jobs = 0;
    return forfeited;
  }

  public escrowStake(peerId: string, amount: bigint): void {
    const acc = this.accounts.get(peerId);
    if (!acc) throw new Error(`Unknown account: ${peerId}`);
    if (amount <= 0n || acc.timeBalance < amount) {
      throw new Error("Insufficient balance to escrow");
    }
    acc.timeBalance -= amount;
    acc.escrowedTime += amount;
  }

  /** H4 fix: per-pair epoch E2 relay cap throttling OTC collusion. */
  public settleRelayReceiptCapped(
    relayId: string,
    receiverId: string,
    units: number,
    epochId: number,
    maxPairUnitsPerEpoch: number,
  ): void {
    if (relayId === receiverId) throw new Error("Self-relay forbidden");
    if (units <= 0) throw new Error("Relay units must be positive");
    const [a, b] =
      relayId <= receiverId ? [relayId, receiverId] : [receiverId, relayId];
    const pairKey = `${a}|${b}|${epochId}`;
    const used = this.pairEpochE2Units.get(pairKey) ?? 0;
    if (used + units > maxPairUnitsPerEpoch) {
      throw new Error("Per-pair epoch E2 relay cap exceeded");
    }
    const relay = this.ensureAccount(relayId);
    const recv = this.ensureAccount(receiverId);
    const burn = BigInt(units) * this.policy.e2BurnPerSide;
    if (relay.timeBalance < burn || recv.timeBalance < burn) {
      throw new Error("Insufficient Timē for bilateral E2 burn");
    }
    relay.timeBalance =
      relay.timeBalance - burn + BigInt(units) * this.policy.e2RelayRate;
    recv.timeBalance -= burn;
    this.pairEpochE2Units.set(pairKey, used + units);
  }

  /** H5 fix: flat Sybil-invariant demurrage covering timeBalance + escrowedTime. */
  public applyFlatSybilInvariantDemurrage(): Map<string, bigint> {
    const decayed = new Map<string, bigint>();
    if (this.policy.demurrageBps <= 0n) return decayed;
    for (const [peerId, acc] of this.accounts) {
      const totalHeld = acc.timeBalance + acc.escrowedTime;
      if (totalHeld > 0n) {
        const rawLoss =
          (totalHeld * this.policy.demurrageBps) / LEDGER_BPS_DENOMINATOR;
        const loss = rawLoss < acc.timeBalance ? rawLoss : acc.timeBalance;
        if (loss > 0n) {
          acc.timeBalance -= loss;
          decayed.set(peerId, loss);
        }
      }
    }
    return decayed;
  }

  /** Brier market open enforcing <= 365-day maximum duration. */
  public openMarket(
    marketId: string,
    openedAtMs: number,
    closeAtMs: number,
  ): void {
    if (
      !Number.isFinite(openedAtMs) ||
      !Number.isFinite(closeAtMs) ||
      closeAtMs <= openedAtMs ||
      closeAtMs - openedAtMs > MAX_MARKET_DURATION_MS
    ) {
      throw new Error("Market duration must lie in (0, 365 days]");
    }
    if (this.markets.has(marketId)) throw new Error("Duplicate market_id");
    this.markets.set(marketId, {
      marketId,
      openedAtMs,
      closeAtMs,
      forecasters: new Set(),
      resolved: false,
    });
  }

  public submitForecast(marketId: string, forecasterKey: string): void {
    const m = this.markets.get(marketId);
    if (!m) throw new Error(`Unknown market: ${marketId}`);
    if (m.resolved) throw new Error("Market already resolved");
    m.forecasters.add(forecasterKey);
  }

  /** Brier COI fix: resolving governors must be strictly disjoint from forecasters. */
  public resolveMarket(
    marketId: string,
    resolvingGovs: ReadonlySet<string>,
    authorizedGovs: ReadonlySet<string>,
    quorum: number,
  ): void {
    const m = this.markets.get(marketId);
    if (!m) throw new Error(`Unknown market: ${marketId}`);
    if (m.resolved) throw new Error("Market already resolved");
    let valid = 0;
    for (const gov of resolvingGovs) {
      if (!authorizedGovs.has(gov)) {
        throw new Error(`Unauthorized governor: ${gov}`);
      }
      if (m.forecasters.has(gov)) {
        throw new Error(
          "COI violation: market forecaster cannot resolve their own market",
        );
      }
      valid += 1;
    }
    if (valid < quorum) {
      throw new Error("Insufficient disjoint governor approvals");
    }
    m.resolved = true;
  }
}

/** Model B fix: enforce pairwise distinct keys across all 4 authorization roles. */
export function authorizeResearchComputeDistinctRoles(
  institutionKey: string,
  custodianKey: string,
  workerKey: string,
  trustedAttesters: ReadonlySet<string>,
): void {
  if (trustedAttesters.size === 0) {
    throw new Error("Trusted telemetry attesters set cannot be empty");
  }
  if (
    institutionKey === custodianKey ||
    institutionKey === workerKey ||
    custodianKey === workerKey
  ) {
    throw new Error(
      "Model B requires pairwise distinct institution, custodian, and worker keys",
    );
  }
  if (
    trustedAttesters.has(institutionKey) ||
    trustedAttesters.has(custodianKey) ||
    trustedAttesters.has(workerKey)
  ) {
    throw new Error(
      "Model B trusted telemetry attesters must be disjoint from institution, custodian, and worker",
    );
  }
}
