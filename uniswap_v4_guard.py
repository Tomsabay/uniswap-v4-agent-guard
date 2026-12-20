"""
uniswap-v4-agent-guard: Zero-Custody Pre-Signing Swap, PoolKey, Hook Bitmask & Permit2
Policy Firewall for Autonomous AI Agents on Uniswap v4.

License: MIT
Author: Shaofeng Zhao (https://github.com/Tomsabay)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set


# Exact Uniswap v4 Hooks.sol lower-14-bit permission flags encoded in hook contract addresses
V4_HOOK_FLAGS: Dict[str, int] = {
    "BEFORE_INITIALIZE": 1 << 13,
    "AFTER_INITIALIZE": 1 << 12,
    "BEFORE_ADD_LIQUIDITY": 1 << 11,
    "AFTER_ADD_LIQUIDITY": 1 << 10,
    "BEFORE_REMOVE_LIQUIDITY": 1 << 9,
    "AFTER_REMOVE_LIQUIDITY": 1 << 8,
    "BEFORE_SWAP": 1 << 7,
    "AFTER_SWAP": 1 << 6,
    "BEFORE_DONATE": 1 << 5,
    "AFTER_DONATE": 1 << 4,
    "BEFORE_SWAP_RETURNS_DELTA": 1 << 3,
    "AFTER_SWAP_RETURNS_DELTA": 1 << 2,
    "AFTER_ADD_LIQUIDITY_RETURNS_DELTA": 1 << 1,
    "AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA": 1 << 0,
}

# High-risk custom accounting / delta-returning hook flags (can redirect/skimming swap deltas)
DELTA_RETURN_FLAGS = frozenset({
    "BEFORE_SWAP_RETURNS_DELTA",
    "AFTER_SWAP_RETURNS_DELTA",
    "AFTER_ADD_LIQUIDITY_RETURNS_DELTA",
    "AFTER_REMOVE_LIQUIDITY_RETURNS_DELTA",
})

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"
DYNAMIC_FEE_FLAG = 0x800000  # Uniswap v4 LPFeeLibrary.DYNAMIC_FEE_FLAG


def normalize_addr(addr: str) -> str:
    s = addr.strip().lower()
    if not s.startswith("0x") or len(s) != 42:
        raise ValueError(f"Invalid EVM address: {addr}")
    int(s[2:], 16)
    return s


def decode_v4_hook_flags(hook_address: str) -> List[str]:
    """Decode exact Uniswap v4 permission flags encoded in the lowest 14 bits of a hook address."""
    addr = normalize_addr(hook_address)
    if addr == ZERO_ADDRESS:
        return []
    low14 = int(addr[-4:], 16) & 0x3FFF
    return [name for name, mask in V4_HOOK_FLAGS.items() if (low14 & mask) != 0]


@dataclass(frozen=True)
class PoolKey:
    currency0: str
    currency1: str
    fee: int           # hundredths of a bip (e.g. 500 = 0.05%, 3000 = 0.30%, or 0x800000 dynamic)
    tick_spacing: int
    hooks: str


@dataclass(frozen=True)
class SwapProposal:
    proposal_id: str
    chain_id: int
    pool_key: PoolKey
    zero_for_one: bool
    amount_in_usd: float
    quoted_out_usd: float
    min_out_usd: float
    deadline_utc: int
    permit2_allowance_usd: float
    permit2_expiration_utc: int
    recipient: str


@dataclass(frozen=True)
class GuardPolicy:
    allowed_chain_ids: Set[int] = field(default_factory=lambda: {1, 8453, 42161, 10})
    max_single_swap_usd: float = 500.0
    max_rolling_24h_usd: float = 2_000.0
    max_slippage_bps: int = 100              # 1.00% hard slippage cap
    max_pool_fee_pips: int = 10_000          # 1.00% LP fee cap
    allow_dynamic_fee_pools: bool = False
    allow_delta_returning_hooks: bool = False
    hook_allowlist: Set[str] = field(default_factory=lambda: {ZERO_ADDRESS})
    max_deadline_horizon_sec: int = 300      # 5 min max pending swap deadline
    max_permit2_multiplier: float = 1.05     # Reject infinite/oversized Permit2 approvals
    max_permit2_ttl_sec: int = 3_600         # 1h max Permit2 allowance TTL
    recipient_allowlist: Optional[Set[str]] = None


@dataclass(frozen=True)
class PolicyDecision:
    decision: str  # ALLOW | DENY
    proposal_id: str
    decoded_hook_flags: List[str]
    effective_slippage_bps: float
    violations: List[str]
    audit_receipt_sha256: str


class VelocityLedger:
    """SQLite WAL idempotency & rolling 24-hour spend-velocity ledger (zero custody)."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.conn = sqlite3.connect(db_path)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approved_swaps (
                proposal_id TEXT PRIMARY KEY,
                amount_usd REAL NOT NULL,
                ts_utc INTEGER NOT NULL
            )
            """
        )
        self.conn.commit()

    def is_duplicate(self, proposal_id: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM approved_swaps WHERE proposal_id = ?", (proposal_id,)).fetchone()
        return row is not None

    def rolling_24h_usd(self, now_utc: int) -> float:
        cutoff = now_utc - 86_400
        row = self.conn.execute("SELECT COALESCE(SUM(amount_usd), 0.0) FROM approved_swaps WHERE ts_utc >= ?", (cutoff,)).fetchone()
        return float(row[0])

    def record(self, proposal_id: str, amount_usd: float, now_utc: int) -> None:
        self.conn.execute(
            "INSERT INTO approved_swaps (proposal_id, amount_usd, ts_utc) VALUES (?, ?, ?)",
            (proposal_id, amount_usd, now_utc),
        )
        self.conn.commit()


def evaluate_swap(
    proposal: SwapProposal,
    policy: GuardPolicy,
    ledger: Optional[VelocityLedger] = None,
    now_utc: Optional[int] = None,
) -> PolicyDecision:
    now = int(time.time()) if now_utc is None else int(now_utc)
    violations: List[str] = []

    if proposal.chain_id not in policy.allowed_chain_ids:
        violations.append(f"DISALLOWED_CHAIN_ID:{proposal.chain_id}")

    # Validate addresses & canonical PoolKey ordering (currency0 < currency1)
    try:
        c0 = normalize_addr(proposal.pool_key.currency0)
        c1 = normalize_addr(proposal.pool_key.currency1)
        hook = normalize_addr(proposal.pool_key.hooks)
        rcpt = normalize_addr(proposal.recipient)
    except ValueError as e:
        violations.append(f"MALFORMED_ADDRESS:{e}")
        hook = ZERO_ADDRESS
        c0 = c1 = rcpt = ZERO_ADDRESS

    if c0 >= c1:
        violations.append("NON_CANONICAL_POOLKEY_ORDER:currency0>=currency1")

    # Decode Uniswap v4 hook address permission bitmask
    hook_flags = decode_v4_hook_flags(hook) if not violations else []
    allowed_hooks = {normalize_addr(a) for a in policy.hook_allowlist}
    if hook not in allowed_hooks:
        violations.append(f"UNTRUSTED_HOOK_ADDRESS:{hook}")

    if not policy.allow_delta_returning_hooks:
        bad_flags = [f for f in hook_flags if f in DELTA_RETURN_FLAGS]
        if bad_flags:
            violations.append(f"DELTA_RETURNING_HOOK_BLOCKED:{','.join(bad_flags)}")

    # Pool fee & tickSpacing checks
    if proposal.pool_key.fee == DYNAMIC_FEE_FLAG:
        if not policy.allow_dynamic_fee_pools:
            violations.append("DYNAMIC_FEE_POOL_DISALLOWED")
    elif proposal.pool_key.fee < 0 or proposal.pool_key.fee > policy.max_pool_fee_pips:
        violations.append(f"EXCESSIVE_POOL_FEE:{proposal.pool_key.fee}>{policy.max_pool_fee_pips}")

    if proposal.pool_key.tick_spacing <= 0 or proposal.pool_key.tick_spacing > 32767:
        violations.append(f"INVALID_TICK_SPACING:{proposal.pool_key.tick_spacing}")

    # Slippage & single-swap spend cap
    if proposal.amount_in_usd <= 0:
        violations.append("NON_POSITIVE_AMOUNT_IN")
    elif proposal.amount_in_usd > policy.max_single_swap_usd:
        violations.append(f"EXCEEDS_SINGLE_SWAP_CAP:{proposal.amount_in_usd:.2f}>{policy.max_single_swap_usd:.2f}")

    if proposal.quoted_out_usd <= 0 or proposal.min_out_usd <= 0:
        violations.append("ZERO_MIN_AMOUNT_OUT_SANDWICH_RISK")
        slippage_bps = 10_000.0
    else:
        slippage_bps = max(0.0, (1.0 - (proposal.min_out_usd / proposal.quoted_out_usd)) * 10_000.0)
        if slippage_bps > policy.max_slippage_bps:
            violations.append(f"EXCEEDS_SLIPPAGE_CAP:{slippage_bps:.1f}bps>{policy.max_slippage_bps}bps")

    # Deadline freshness & Permit2 bounded-allowance hygiene
    if proposal.deadline_utc <= now:
        violations.append("EXPIRED_SWAP_DEADLINE")
    elif proposal.deadline_utc - now > policy.max_deadline_horizon_sec:
        violations.append(f"STALE_DEADLINE_HORIZON:{proposal.deadline_utc - now}s>{policy.max_deadline_horizon_sec}s")

    if proposal.permit2_allowance_usd > proposal.amount_in_usd * policy.max_permit2_multiplier:
        violations.append(
            f"EXCESSIVE_PERMIT2_ALLOWANCE:{proposal.permit2_allowance_usd:.2f}>{proposal.amount_in_usd * policy.max_permit2_multiplier:.2f}"
        )
    if proposal.permit2_expiration_utc - now > policy.max_permit2_ttl_sec:
        violations.append(f"EXCESSIVE_PERMIT2_TTL:{proposal.permit2_expiration_utc - now}s>{policy.max_permit2_ttl_sec}s")

    # Recipient allowlist
    if policy.recipient_allowlist is not None:
        allowed_rcpts = {normalize_addr(a) for a in policy.recipient_allowlist}
        if rcpt not in allowed_rcpts:
            violations.append(f"UNAUTHORIZED_RECIPIENT:{rcpt}")

    # Idempotency & 24h velocity checks
    if ledger is not None:
        if ledger.is_duplicate(proposal.proposal_id):
            violations.append(f"DUPLICATE_PROPOSAL_ID_REPLAY:{proposal.proposal_id}")
        else:
            spent = ledger.rolling_24h_usd(now)
            if spent + proposal.amount_in_usd > policy.max_rolling_24h_usd:
                violations.append(
                    f"EXCEEDS_24H_VELOCITY_CAP:{spent + proposal.amount_in_usd:.2f}>{policy.max_rolling_24h_usd:.2f}"
                )

    decision = "ALLOW" if not violations else "DENY"
    if decision == "ALLOW" and ledger is not None:
        ledger.record(proposal.proposal_id, proposal.amount_in_usd, now)

    receipt_payload = json.dumps(
        {
            "proposal_id": proposal.proposal_id,
            "decision": decision,
            "violations": violations,
            "hook_flags": hook_flags,
            "ts_utc": now,
        },
        sort_keys=True,
    ).encode("utf-8")
    receipt_hash = hashlib.sha256(receipt_payload).hexdigest()

    return PolicyDecision(
        decision=decision,
        proposal_id=proposal.proposal_id,
        decoded_hook_flags=hook_flags,
        effective_slippage_bps=round(slippage_bps, 2),
        violations=violations,
        audit_receipt_sha256=receipt_hash,
    )


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Uniswap v4 Agent Pre-Signing Policy Firewall CLI")
    p.add_argument("hook_address", help="Inspect lower-14-bit Uniswap v4 permission flags of a hook contract address")
    args = p.parse_args(argv)
    flags = decode_v4_hook_flags(args.hook_address)
    risky = [f for f in flags if f in DELTA_RETURN_FLAGS]
    print(json.dumps({"hook": normalize_addr(args.hook_address), "flags": flags, "delta_return_risk": risky}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
