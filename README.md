# SLH-DSA-SHA2-128s On-Chain Verifier

[![ACVP Tests](https://github.com/PQWeb3/slh-dsa-verifier-solidity/actions/workflows/acvp_test.yaml/badge.svg)](https://github.com/PQWeb3/slh-dsa-verifier-solidity/actions/workflows/acvp_test.yaml)
[![Fuzz Tests](https://github.com/PQWeb3/slh-dsa-verifier-solidity/actions/workflows/fuzz_test.yaml/badge.svg)](https://github.com/PQWeb3/slh-dsa-verifier-solidity/actions/workflows/fuzz_test.yaml)
<br>
![License](badges/License-Apache%202.0-blue.svg)
![Solidity](badges/Solidity-0.8.37.svg)
![Standard](badges/FIPS%20205-SLH-DSA-SHA2-128s-purple.svg)
![Verification Gas](badges/Verification-~714k--934k%20Gas-orange.svg)

On-chain verifier for **SLH-DSA-SHA2-128s** signatures (FIPS 205), written entirely in Solidity/Yul.
<br>
Verification only — no signing. The caller supplies an already encoded message `M'`; the contract hashes its raw bytes without adding any prefix.

---

## Project Structure

```text
.
├── .github/                              # GitHub configuration
│   └── workflows/                        # CI/CD workflows
├── CI_Test/                              # Test suite
│   ├── CI_Test.py                        # ACVP AFT test runner
│   ├── CI_Fuzz_Test.py                   # Randomized fuzz Test runner(default 10,000 cases)
│   └── internalProjection.json           # ACVP AFT test vectors
├── build_artifacts/                      # Build outputs
│   ├── Solidity-Standard-JSON-Input.json # Solc standard JSON input
│   └── solc-v0.8.37_compiled_output.json # Compiled bytecode and ABI
├── contract/                             # Source code
│   └── SlhDsaSha2128s.sol                # Main verification contract
├── badges/                               # Local badge SVGs for README
├── LICENSE                               # Apache-2.0 license
├── .gitattributes                        # Linguist language stats config
└── README.md                             # Project documentation
```

---

## Why this implementation

- **Single-file, no dependencies** — one `.sol` file, pure Solidity/Yul, no external contracts or libraries.
- **Reproducible build without Foundry** — standard-json input + solc 0.8.37, byte-identical output.
- **Tested against NIST vectors and randomized fuzz** — ACVP AFT vectors plus 10,000 fuzz cases judged by an independent reference implementation.

---

## Build

The contract is compiled with **solc 0.8.37**. The repository ships a ready-to-use standard-json input at `build_artifacts/Solidity-Standard-JSON-Input.json` that already contains the source, compiler settings (`optimizer`, `evmVersion`, `viaIR`, `outputSelection`), and expected output selection.

Confirm the compiler version:

```bash
solc --version
```

It must report `0.8.37+commit.f401782d`. If not, install and select it:

```bash
solc-select install 0.8.37
solc-select use 0.8.37
solc --version
```

If you prefer not to use `solc-select`, download the official `v0.8.37` binary directly from the [Solidity releases page](https://github.com/argotorg/solidity/releases/tag/v0.8.37).

Compile via the JSON input:

```bash
solc --standard-json build_artifacts/Solidity-Standard-JSON-Input.json build_artifacts/solc-v0.8.37_compiled_output.json
```

The resulting artifact contains the ABI and bytecode used by the test runner. Because the settings travel with the input file, any `solc 0.8.37` produces byte-identical output.

---

## Interface

```solidity
function verifySlhDsaSha2128s(
    bytes calldata pk,
    bytes calldata message,
    bytes calldata sig
) external view returns (bool isValid);
```

- `pk`: 32 bytes, `PK.seed || PK.root`.
- `message`: already encoded `M'`.
- `sig`: 7,856 bytes.
- Returns `false` on bad lengths (`pk != 32`, `sig != 7856`), any SHA-256 precompile failure, or an invalid signature.
- Returns `true` on a valid signature.

The contract implements **FIPS 205 §9.3 / Algorithm 20** (`slh_verify_internal`): a pure function of `(PK, M', SIG)` returning a boolean. It deliberately does not implement the outer `slh_verify` wrapper, so there is no `0x00` domain-separation padding and no pre-hash step on-chain. Taking `M'` as opaque bytes lets the caller choose their own domain separation, context string, and message framing, as long as the off-chain signer encodes `M'` consistently. One deployment serves both pure and pre-hash flows. The trade-off: callers must encode `M'` themselves.

---

## Parameters

| Parameter | Value | Meaning |
|-----------|-------|---------|
| `n` | 16 | Hash output size (bytes) |
| `h` | 9 | Per-layer tree height |
| `d` | 7 | Number of XMSS layers |
| `a` | 12 | FORS tree height |
| `k` | 14 | Number of FORS trees |
| `w` | 16 | Winternitz parameter (WOTS+ chain length) |
| hash | SHA-256 | Hash function |

Signature: **7,856 bytes**. Public key: **32 bytes**.

---

## Signature layout

| Offset | Size | Field |
|--------|------|-------|
| `[0, 16]` | 16 B | `R` (randomizer) |
| `[16, 2928]` | 2,912 B | FORS signature: `k * (1 + a) * n = 14 * 13 * 16` |
| `[2928, 7856]` | 4,928 B | 7 XMSS layers, `704 B` each |

Each XMSS layer (`704 B`): WOTS+ chain values `35 * 16 = 560 B`, then authentication path `9 * 16 = 144 B`.

Each FORS item (`208 B`): secret key value `16 B`, then authentication path `12 * 16 = 192 B`.

---

## Verification flow

Algorithm 20, as implemented:

```
inner  = SHA256(R || pk || M')                                  // pk = PK.seed || PK.root
digest = SHA256(R || PK.seed || inner || 0x00000000)
md, idx_tree, idx_leaf = split(digest)
PK_FORS = fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)
accept  = ht_verify(PK_FORS, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)
```

With `n=16, k=14, a=12, h=9, d=7`: `md` is 21 bytes, `idx_tree` is 54 bits, `idx_leaf` is 9 bits.

**FORS** (`k=14` trees, height `a=12`): for each tree, hash the leaf value, walk the 12-level auth path to a root, store it; then compress the 14 roots into `x`. **XMSS** (`d=7` layers, height `h=9`): for each layer, derive the 35 WOTS+ chain values (16-nibble base plus 3-nibble checksum), compress them, walk the 9-level auth path to the layer root, then update `leaf = tree mod 2^h`, `tree >>= h`. Finally compare the top-layer root against `PK.root`.

---

## Test

### Prerequisites

- Python 3.10+ and `web3` (`pip install web3`).
- **Anvil must be resolvable via `PATH`.**
- Network access to `https://ethereum-rpc.publicnode.com` (for Anvil to fork block).

Verify Anvil is on `PATH` before running the suite:

```bash
anvil --version        # Linux/macOS
where anvil            # Windows (cmd)
Get-Command anvil      # Windows (PowerShell)
```

If the command is not found, install Foundry and add its `bin` directory to
`PATH`:

```bash
# Linux/macOS
curl -L https://foundry.paradigm.xyz | bash
foundryup
export PATH="$HOME/.foundry/bin:$PATH"     # add to ~/.bashrc / ~/.zshrc

# Windows (PowerShell)
# follow the Foundry Windows install instructions, then:
$env:PATH = "$env:USERPROFILE\.foundry\bin;$env:PATH"
```

`foundryup` installs `anvil` to `~/.foundry/bin/` by default, or to
`$FOUNDRY_DIR/bin/` if `FOUNDRY_DIR` is set. Make sure that directory is on
`PATH` in the same shell that runs `python CI_Test.py`.

Run:

```bash
python CI_Test.py
```

If Anvil cannot be found, the runner exits with code `3` and prints
`FATAL: [WinError 2] ...` / `FATAL: [Errno 2] No such file or directory: 'anvil'`.

The runner starts a forked Anvil at the latest block, deploys `SlhDsaSha2128s` from `build_artifacts/solc-v0.8.37_compiled_output.json`, loads the ACVP AFT vectors from `internalProjection.json` (filtering `testType == "AFT"`, `parameterSet == "SLH-DSA-SHA2-128s"`, `preHash == "pure"`), and runs every case, printing a per-case table and summary.

Exit codes: `0` all passed, `1` at least one `FAIL` or no matching groups, `2` environment/RPC failure, `3` exception.

---

## Fuzz

In addition to the ACVP AFT vectors, the repository ships a randomized fuzz runner that **generates its own test cases** instead of replaying fixed vectors. Each case is signed with the reference implementation, then judged against the deployed contract.

### Prerequisites
- Same as [Test](#test) — Python 3.10+, `web3`, Anvil on `PATH`.
- `pqcrypto` (`pip install pqcrypto`).

### How cases are generated

- **Random messages**: length drawn uniformly from `0..4096` bytes, contents uniformly random.
- **Random keys**: a fresh `(pk, sk)` pair per case via the reference `keygen()`.
- **Positive/negative 50/50**:
  - `POS` — the signature is valid; the contract must return `true`.
  - `NEG` — one of `sig` / `msg` / `pk` is tampered with (flip one random bit, append one random byte, or flip one bit of `pk`). The case is only kept if the reference verifier rejects it, so the expected value is never guessed.
- **Expected values come from the reference implementation**, not from the contract, so a wrong contract shows up as `FAIL` on a specific `tcId`.

### Message encoding (`M'`)

The reference library (`pqcrypto.sign.slh_dsa_sha2_128s`) takes a raw `M` and **internally pads it** to `M' = 0x00 || 0x00 || M` (empty context). The contract, by design, takes `M'` as opaque bytes and adds no prefix. The runner therefore:

| Stage | Input |
|-------|-------|
| `ref_sign(sk, M)` / `ref_verify(pk, M, sig)` | raw `M` |
| contract `verifySlhDsaSha2128s(pk, M', sig)` | explicit `M' = build_m_prime(M)` |

A startup self-check signs a probe message and asserts that `verify(M)` succeeds while `verify(M')` fails. If `pqcrypto` ever changes its padding behaviour, the runner aborts with a clear message instead of silently producing wrong verdicts.

### Running

```bash
# default: 10,000 cases, deterministic message seed
python fuzz_runner.py

# explicit count / seed
python fuzz_runner.py --cases 10000 --seed 20261212

# dump generated cases (pk/sig/msg/expected) for later replay
python fuzz_runner.py --cases 10000 --dump fuzz_cases.json

# replay a previous run without regenerating
python fuzz_runner.py --replay fuzz_cases.json
```

Default invocation generates **10,000 cases**. Key generation uses fresh randomness, so every run explores new `(pk, sig, msg)` triples; `--seed` only fixes the message RNG, so two runs with the same seed still use different keys. Use `--dump` to freeze a concrete suite for reproducibility.

### Output

A per-case table with `TC / KIND / RSLT / GAS` (`KIND` is `POS` or `NEG:sig|msg|pk`), followed by a summary box:

```
+---------+-------+
| SUMMARY | VALUE |
+---------+-------+
| Total   | 10000 |
| Pass    | 10000 |
| Fail    | 0     |
| Err     | 0     |
| Gas Min | ...   |
| Gas Max | ...   |
| Gas Avg | ...   |
+---------+-------+
```

Gas statistics are collected only from positive cases (negatives may revert and have no meaningful estimate).

### Exit codes

Same as the ACVP runner: `0` all passed, `1` at least one `FAIL`, `2` environment/RPC failure, `3` exception.

### Notes

- A full 10,000-case run deploys once and issues 10,000 `eth_call`s, so runtime is dominated by Anvil round-trips, not by hashing. Lower `--cases` for quick local checks.
- Negatives that cause the contract to revert are counted as `PASS` (rejection is the expected outcome). If you need revert-reason granularity, inspect the log file.
- `fuzz_cases.json` contains raw `pk`/`sig`/`msg`; it is safe to attach to CI artifacts but should not be treated as secret material.

---

## Gas

| Item | Value |
|------|-------|
| Deployment | ~430k–450k gas |
| Per verification (all-in, incl. calldata) | ~861k–1,081k gas |
| Per verification (execution only, excl. calldata) | ~714k–934k gas |
| Calldata cost (implied) | ~147k gas |

Per-verification cost is dominated by SHA-256 precompile calls, whose count is fixed by FIPS 205 and scales with the parameter set. The CI runner calls `estimate_gas` on positive cases and reports `Gas Min/Max/Avg`, so a regression shows up directly in the summary table.
<br>
The optimizations below target the memory operations around each call and the number of calls actually needed — not the hash count itself.

---

## Implementation notes

- Entirely **Yul** in one `assembly ("memory-safe")` block.
- One contiguous memory region, allocated once; `0x40` is bumped exactly once.
- Buffers are time-multiplexed; `message` is dead after `inner` and its memory is reclaimed by the main loop.
- WOTS+ chains overwrite their own node with the SHA-256 output (zero-copy).
- The only explicit copy is `mcopy` inside `compress`.
- ADRS encoding follows FIPS 205 §2.5.

### Memory layout

One region at `p`, size `SIZE = align32(max(48 + |M'|, 1292))`; `1292` is the main-loop high-water mark, `1312` its 32-byte rounding.

```
p+0    .. 16     PK.seed (fixed prefix)
p+16   .. 48     low ADRS (fixed prefix)
p+64   .. 86     ADRS high 22 B (overwritten each hash)
p+85   .. 86     ADRS hash-address last byte (WOTS+ j)
p+86   .. 102    hash node x
p+102  .. 118    hash node sibling
p+86   .. 732    payload / compress input (max 646 B)
p+732  .. 1292   nodes (35 * 16 = 560 B)
```

During entry hashing, `p+0` holds `R` and `p+16..48` holds `pk`; the digest step reuses `p+0..68`. Every main-loop hash is `H(PK.seed || ADRS || data)`, so the `staticcall` input always starts at `p` and one call site hashes prefix and data.

### Gas optimizations

- **Single memory allocation.** One region at `p = mload(0x40)`, sized once. `0x40` is bumped exactly once, so there is no repeated free-memory-pointer traffic and no allocator overhead in the hot loop.
- **Time-multiplexed buffers.** `inner`, `digest`, and the main-loop payload overlay the same window. After `inner` is computed, `message` is dead and its memory is reused, keeping the region small and improving cache locality.
- **Zero-copy WOTS+ chains.** Each chain iteration calls `staticcall(gas(), 2, p, 102, add(p, 86), 32)`, writing the SHA-256 output directly over the input node. The 35 chains per XMSS layer need no separate output buffer and no per-chain `mcopy`.
- **Minimal `mcopy`.** The only explicit copy is in `compress`, where the 35 WOTS+ nodes (or 14 FORS roots) must be placed contiguously after `PK.seed + low ADRS`. Everywhere else, data is hashed in place.
- **Fixed-prefix hashing.** The region is laid out so `PK.seed` and the low ADRS bytes sit at `p+0..64` and variable data starts at `p+86`; the `staticcall` input always starts at `p`, so a single call site hashes prefix and data without re-copying the prefix.
- **One-byte ADRS hash address.** The WOTS+ hash address `j` is written with `mstore8(add(p, 85), j)` instead of rewriting the full 32-byte ADRS word, avoiding a wider store per chain step.
- **Pre-shifted ADRS bases.** FORS and XMSS compute `base` and `baseHi` once per tree/layer and reuse them with `or`/`shl` inside the inner loops, instead of rebuilding the ADRS word per hash.
- **Branch-free sibling ordering.** The auth-path loop uses a `switch` on the current bit to place `x` and the sibling in left/right order, avoiding conditional copies and keeping the two `mstore`s adjacent.
- **No revert paths in the hot loop.** Precompile failures return `false` immediately via `mstore(0, 0) return(0, 32)`, so the success path stays linear and the compiler does not need to materialize revert data.
- **`viaIR` + optimizer.** The artifact is built with `viaIR` and the optimizer enabled, letting the Yul pipeline eliminate redundant stack/memory shuffling around `staticcall` sites.

## Support

This project is maintained independently. If you find this on-chain verifier useful for your research or production environment, consider supporting the ongoing development and **mainnet deployment costs**.

Your contributions directly fund:
- **Mainnet Deployment**: Covering the significant Gas fees required to deploy and verify contracts on Ethereum Mainnet.
- **Compliance & Maintenance**: Ensuring the implementation remains aligned with the latest FIPS 205 standards and ACVP test vectors.
- **Optimization**: Continuous Yul-level optimizations to reduce verification costs for all users.

**Ethereum ETH**: `0x3F45237103EA715a21ca63e53E19AD8690088E72`

*Every contribution helps keep this post-quantum cryptographic infrastructure alive and accessible on-chain.*

## Security notes

- Verification-only: the contract cannot sign; key management is off-chain.
- No reverts on malformed input: callers must check the boolean.
- Relies on the SHA-256 precompile at `0x02`; on chains without it, verification returns `false`.

## License

Apache-2.0.