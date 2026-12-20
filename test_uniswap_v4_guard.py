import unittest

from uniswap_v4_guard import (
    DYNAMIC_FEE_FLAG,
    ZERO_ADDRESS,
    GuardPolicy,
    PoolKey,
    SwapProposal,
    VelocityLedger,
    decode_v4_hook_flags,
    evaluate_swap,
)

NOW = 1_797_800_000
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
WETH = "0x4200000000000000000000000000000000000006"
TREASURY = "0xd1fde5fd57d90087b384cc79102a8d99b622056a"


def make_clean_swap(pid: str = "swap-001", **overrides) -> SwapProposal:
    base = dict(
        proposal_id=pid,
        chain_id=8453,
        pool_key=PoolKey(currency0=WETH, currency1=USDC, fee=500, tick_spacing=10, hooks=ZERO_ADDRESS),
        zero_for_one=True,
        amount_in_usd=250.0,
        quoted_out_usd=249.5,
        min_out_usd=248.0,
        deadline_utc=NOW + 120,
        permit2_allowance_usd=250.0,
        permit2_expiration_utc=NOW + 600,
        recipient=TREASURY,
    )
    base.update(overrides)
    return SwapProposal(**base)


class TestUniswapV4AgentGuard(unittest.TestCase):
    def test_clean_hookless_swap_allowed(self):
        ledger = VelocityLedger()
        pol = GuardPolicy(recipient_allowlist={TREASURY})
        res = evaluate_swap(make_clean_swap(), pol, ledger, now_utc=NOW)
        self.assertEqual(res.decision, "ALLOW")
        self.assertEqual(res.violations, [])
        self.assertEqual(res.decoded_hook_flags, [])

    def test_hook_bitmask_decoding_and_delta_return_block(self):
        # Lower 14 bits = BEFORE_SWAP (1<<7 = 0x80) | BEFORE_SWAP_RETURNS_DELTA (1<<3 = 0x08) = 0x0088
        risky_hook = "0x1111111111111111111111111111111111110088"
        flags = decode_v4_hook_flags(risky_hook)
        self.assertIn("BEFORE_SWAP", flags)
        self.assertIn("BEFORE_SWAP_RETURNS_DELTA", flags)

        pk = PoolKey(currency0=WETH, currency1=USDC, fee=500, tick_spacing=10, hooks=risky_hook)
        pol = GuardPolicy(hook_allowlist={ZERO_ADDRESS, risky_hook}, allow_delta_returning_hooks=False)
        res = evaluate_swap(make_clean_swap("swap-delta", pool_key=pk), pol, now_utc=NOW)
        self.assertEqual(res.decision, "DENY")
        self.assertTrue(any("DELTA_RETURNING_HOOK_BLOCKED" in v for v in res.violations))

    def test_untrusted_hook_and_dynamic_fee_blocked(self):
        unknown_hook = "0x22222222222222222222222222222222222200c0"
        pk = PoolKey(currency0=WETH, currency1=USDC, fee=DYNAMIC_FEE_FLAG, tick_spacing=60, hooks=unknown_hook)
        res = evaluate_swap(make_clean_swap("swap-dyn", pool_key=pk), GuardPolicy(), now_utc=NOW)
        self.assertEqual(res.decision, "DENY")
        self.assertTrue(any("UNTRUSTED_HOOK_ADDRESS" in v for v in res.violations))
        self.assertTrue(any("DYNAMIC_FEE_POOL_DISALLOWED" in v for v in res.violations))

    def test_sandwich_slippage_and_infinite_permit2_blocked(self):
        bad = make_clean_swap(
            "swap-sandwich",
            min_out_usd=200.0,               # ~19.8% slippage!
            permit2_allowance_usd=999_999.0, # infinite/oversized Permit2 approval!
            permit2_expiration_utc=NOW + 86_400 * 30,
        )
        res = evaluate_swap(bad, GuardPolicy(), now_utc=NOW)
        self.assertEqual(res.decision, "DENY")
        self.assertTrue(any("EXCEEDS_SLIPPAGE_CAP" in v for v in res.violations))
        self.assertTrue(any("EXCESSIVE_PERMIT2_ALLOWANCE" in v for v in res.violations))
        self.assertTrue(any("EXCESSIVE_PERMIT2_TTL" in v for v in res.violations))

    def test_duplicate_retry_and_24h_velocity_cap(self):
        ledger = VelocityLedger()
        pol = GuardPolicy(max_single_swap_usd=400.0, max_rolling_24h_usd=600.0)
        r1 = evaluate_swap(make_clean_swap("s1", amount_in_usd=350.0, permit2_allowance_usd=350.0), pol, ledger, now_utc=NOW)
        self.assertEqual(r1.decision, "ALLOW")

        # Duplicate retry blocked
        r_dup = evaluate_swap(make_clean_swap("s1", amount_in_usd=350.0, permit2_allowance_usd=350.0), pol, ledger, now_utc=NOW + 5)
        self.assertEqual(r_dup.decision, "DENY")
        self.assertTrue(any("DUPLICATE_PROPOSAL_ID_REPLAY" in v for v in r_dup.violations))

        # 24h velocity ceiling blocked (350 + 300 > 600)
        r_vel = evaluate_swap(make_clean_swap("s2", amount_in_usd=300.0, permit2_allowance_usd=300.0), pol, ledger, now_utc=NOW + 10)
        self.assertEqual(r_vel.decision, "DENY")
        self.assertTrue(any("EXCEEDS_24H_VELOCITY_CAP" in v for v in r_vel.violations))

    def test_prompt_injected_attacker_recipient_blocked(self):
        pol = GuardPolicy(recipient_allowlist={TREASURY})
        evil = make_clean_swap("swap-evil", recipient="0xdead00000000000000000000000000000000beef")
        res = evaluate_swap(evil, pol, now_utc=NOW)
        self.assertEqual(res.decision, "DENY")
        self.assertTrue(any("UNAUTHORIZED_RECIPIENT" in v for v in res.violations))


if __name__ == "__main__":
    unittest.main()
