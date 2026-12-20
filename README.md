# uniswap-v4-agent-guard

Zero-custody, deterministic **Pre-Signing Swap, PoolKey, Hook-Bitmask & Permit2 Policy Firewall** for autonomous AI agents and MCP servers transacting on **Uniswap v4** (MIT License).

## Why This Exists
When autonomous LLM agents execute Uniswap v4 swaps via MCP tools or automated treasury scripts, prompt injection and unverified custom hooks create new high-severity failure modes:
- **Malicious delta-returning v4 hooks** (`BEFORE_SWAP_RETURNS_DELTA`, `AFTER_SWAP_RETURNS_DELTA`) skimming swap output via custom accounting.
- **Unbounded slippage (`minAmountOut = 0`)** and stale swap deadlines exposing agents to immediate sandwich MEV extraction.
- **Oversized or long-lived Permit2 approvals** left open after a single agent call.
- **Retry loops and recipient hijacking** draining treasury balances under prompt injection.

`uniswap-v4-agent-guard` holds **zero private keys**. It runs as a deterministic verification gate before any signer touches a transaction, decoding the exact lower-14-bit Uniswap v4 `Hooks.sol` permission bitmask, verifying canonical `PoolKey` ordering, enforcing hard slippage/fee/Permit2/recipient/24h-velocity limits, and emitting a SHA-256 `PolicyDecision` audit receipt.

## Quick Start

```bash
python3 -m unittest -v test_uniswap_v4_guard.py
python3 uniswap_v4_guard.py 0x1111111111111111111111111111111111110088
```

## License & Contact
MIT License — Shaofeng Zhao ([github.com/Tomsabay](https://github.com/Tomsabay), [tomsabay.github.io](https://tomsabay.github.io), `hieuhaquoc1@gmail.com`).
