# v4-hook-flag-check

Catch a Uniswap v4 hook address whose permission bits do not match what its author says the hook does.

[![Checks](https://github.com/bde-labs/v4-hook-flag-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/v4-hook-flag-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

**An engineering checker on made-up addresses, not advice.**

This is an engineering checker for **made-up** Uniswap v4 hook addresses. In v4 a hook's permissions are the lowest 14 bits of its own contract address, so the checker decodes those bits and flags an address that does not match what the author says the hook does, or that the pool contract would refuse. It judges address bits only: it says nothing about whether a hook is safe, profitable or worth using, and it is not investment, trading or security advice. The rules are restated from Uniswap v4-core `Hooks.sol` (MIT, commit bea7f6d) and `LPFeeLibrary.sol`; no source file is copied. Python 3 standard library only, no network, no RPC, no files written. Use invented addresses only.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/v4-hook-flag-check v4-hook-flag-check HOOKS_JSON

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/v4-hook-flag-check
v4-hook-flag-check HOOKS_JSON

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/v4-hook-flag-check.git && cd v4-hook-flag-check
python3 -B -m v4_hook_flag_check samples/clean.json
bash check
```

Output of `python3 -B -m v4_hook_flag_check samples/mismatch.json` (exit code 1):

```text
samples/mismatch.json extra-declared permission-mismatch error: beforeDonate is declared but not set in the address
samples/mismatch.json extra-in-address permission-mismatch error: afterAddLiquidity is set in the address but not declared
samples/mismatch.json both-ways permission-mismatch error: afterSwap is set in the address but not declared
samples/mismatch.json both-ways permission-mismatch error: afterDonate is declared but not set in the address
samples/mismatch.json empty-declared permission-mismatch error: beforeSwap is set in the address but not declared
hooks: 5, findings: 5
```

## Use

    python3 -B -m v4_hook_flag_check HOOKS_JSON
    bash check

The file is UTF-8 JSON of at most 1,000,000 bytes: `{"hooks": [{"name": "...", "address": "0x<40 hex>", "fee": 3000, "declared": ["beforeSwap"]}]}` with 1 to 1000 entries (see `samples/`). `fee` is the pool fee as an integer written without a point or exponent; 8388608 (0x800000) means a dynamic-fee pool. `declared` is a list of the 14 flag names, in any order: beforeInitialize, afterInitialize, beforeAddLiquidity, afterAddLiquidity, beforeRemoveLiquidity, afterRemoveLiquidity, beforeSwap, afterSwap, beforeDonate, afterDonate, beforeSwapReturnDelta, afterSwapReturnDelta, afterAddLiquidityReturnDelta, afterRemoveLiquidityReturnDelta. Extra members in an entry are ignored.

Output is one line per finding, `<file> <name> <reason-code> error: <text>`, then `hooks: N, findings: F`. An entry with a bad name is shown as `entry-N` (its 1-based position). Exit 0 with no finding, 1 with at least one, 2 for a bad file or usage (not JSON, not an object with exactly the key hooks, hooks not a list of 1 to 1000, a repeated key, NaN, a bad option).

## Checks

- Decode: flag bits run from bit 13 (beforeInitialize) down to bit 0 (afterRemoveLiquidityReturnDelta) in the order above; bits above 13 are ignored. Address 0x...2400 decodes to beforeInitialize and afterAddLiquidity; 0x...00C0 to beforeSwap and afterSwap.
- permission-mismatch: one finding per flag that is declared but not set in the address, or set in the address but not declared.
- return-delta-without-action: beforeSwapReturnDelta without beforeSwap, afterSwapReturnDelta without afterSwap, afterAddLiquidityReturnDelta without afterAddLiquidity, afterRemoveLiquidityReturnDelta without afterRemoveLiquidity, judged on the address bits.
- no-flags: a non-zero address with no flag in its low 14 bits, unless the fee is 8388608. zero-hook-dynamic-fee: the zero address with fee 8388608. The zero address with a static fee is valid. fee-too-large: a fee other than 8388608 that is above 1000000.
- Input hygiene (reported per entry, never a crash): bad-address (not 0x plus 40 hex digits), missing-field, bad-fee (not a non-negative integer), bad-declared (not a list of at most 100 strings), unknown-flag (a name outside the 14, not echoed), bad-name, bad-entry. Checks that need a valid address or fee are skipped for that entry.

## Open facts and the choices made here

Forks or other chains that change the mask or the flag order were not checked. The address is taken as given; EIP-55 checksum casing is not verified. Out of scope: mining CREATE2 salts, simulating deployments, reading bytecode, checking hook logic, tick spacing or currency order, Uniswap v3 pools and any live chain access.

## Contributing

Bug reports, false positives and new sample files are welcome. Open an issue at
https://github.com/bde-labs/v4-hook-flag-check/issues or start a thread at
https://github.com/bde-labs/v4-hook-flag-check/discussions. Run `bash check` before you send a pull request.
