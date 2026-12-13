#!/usr/bin/env python3
"""SLH-DSA-SHA2-128s FUZZ CI runner.

Generates random test cases (random-length, random-byte messages; random
positive/negative), signs them with the pqcrypto reference implementation,
then judges the deployed SlhDsaSha2128s contract on a forked Anvil chain.

Semantics (asserted at startup):
  - pqcrypto.sign.slh_dsa_sha2_128s sign/verify take a RAW M and internally
    pad it to M' = 0x00 || 0x00 || M (ctx always empty).
  - pqcrypto.verify() returns None on SUCCESS and raises on FAILURE.
    ref_verify() normalizes this to a bool (True = success).
  - The contract verifySlhDsaSha2128s takes an EXPLICIT M', so we must
    build_m_prime(msg) before feeding the contract.

Exit: 0 pass, 1 mismatch, 2 env/RPC, 3 exception.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import signal
import subprocess
import sys
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

# ============================================================================
# COLORS & CONFIG
# ============================================================================
C_RESET = "\033[0m"
C_GREEN = "\033[92m"
C_RED   = "\033[91m"
C_YELLOW= "\033[93m"
C_CYAN  = "\033[96m"
C_BOLD  = "\033[1m"

try:
    from web3 import Web3
except ImportError:
    print("ERROR: pip install web3")
    sys.exit(2)

try:
    from pqcrypto.sign import slh_dsa_sha2_128s as REF
except ImportError:
    print("ERROR: pip install pqcrypto")
    sys.exit(2)

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
COMPILED_JSON = PROJECT_ROOT / "build_artifacts" / "solc-v0.8.37_compiled_output.json"

RPC_FORK = "https://ethereum-rpc.publicnode.com"
CHAIN_ID = 31337
BLOCK_TIME = 12
RPC_TIMEOUT = 60.0

# WARNING: This is a public Anvil private key. DO NOT use in production.
PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

DEPLOY_GAS = 6_000_000
EXPECTED_SIG_LEN = 7856
EXPECTED_PK_LEN = 32
MAX_MSG_LEN = 4096
DEFAULT_CASES = 10000
DEFAULT_SEED = 20261212


# ============================================================================
# EXPLICIT M' (for the contract only): 0x00 || 0x00 || M
# ============================================================================
def build_m_prime(message: bytes) -> bytes:
    return b"\x00\x00" + message


# ============================================================================
# REFERENCE IMPLEMENTATION WRAPPERS: always RAW M
# ============================================================================
def ref_keygen():
    pk, sk = REF.keygen()
    assert len(pk) == EXPECTED_PK_LEN, f"pk len {len(pk)}"
    return pk, sk


def ref_sign(sk, message: bytes) -> bytes:
    sig = REF.sign(sk, message)
    assert len(sig) == EXPECTED_SIG_LEN, f"sig len {len(sig)}"
    return sig


def ref_verify(pk, message: bytes, sig: bytes) -> bool:
    """pqcrypto.verify returns None on success and raises on failure."""
    try:
        REF.verify(pk, message, sig)
        return True
    except Exception:
        return False


# ============================================================================
# STARTUP SELF-CHECK: pin down "pqcrypto pads internally" semantics
# ============================================================================
def assert_pqcrypto_pads_internally() -> None:
    pk, sk = REF.keygen()
    m = b"self-check"
    sig = REF.sign(sk, m)

    ok_raw = ref_verify(pk, m, sig)                     # raw M should succeed
    ok_padded = ref_verify(pk, build_m_prime(m), sig)   # explicit M' should fail

    if not ok_raw:
        raise RuntimeError("pqcrypto.verify(M) did not succeed; API semantics broken")
    if ok_padded:
        raise RuntimeError(
            "pqcrypto.verify(M') succeeded: pqcrypto no longer pads internally "
            "and now treats its input as M'. Update ref_sign/ref_verify to pass "
            "build_m_prime(msg), and adjust judge_one accordingly."
        )
    print(f"{C_CYAN}[self-check] pqcrypto internal M' padding confirmed{C_RESET}")


# ============================================================================
# RANDOM CASE GENERATION: random length, random bytes, POS/NEG 50/50
# ============================================================================
def rand_bytes(rng: random.Random, max_len: int) -> bytes:
    n = rng.randrange(0, max_len + 1)
    return bytes(rng.randrange(256) for _ in range(n))


def tamper_sig(sig: bytes, rng: random.Random) -> bytes:
    """Flip one random bit of one random byte in the signature."""
    idx = rng.randrange(len(sig))
    bit = 1 << rng.randrange(8)
    return sig[:idx] + bytes([sig[idx] ^ bit]) + sig[idx + 1:]


def generate_cases(n: int, seed: int) -> list[dict]:
    """Half positive, half controlled-tamper negative; expected from ref impl."""
    rng = random.Random(seed)
    cases: list[dict] = []
    tid = 1

    while len(cases) < n:
        pk, sk = ref_keygen()
        msg = rand_bytes(rng, MAX_MSG_LEN)
        sig = ref_sign(sk, msg)  # raw M

        want_valid = (len(cases) % 2 == 0)

        if want_valid:
            cases.append({
                "tcId": tid, "kind": "POS",
                "pk": pk.hex(), "sig": sig.hex(), "msg": msg.hex(),
                "expected": True,
            })
        else:
            kind = rng.choice(["sig", "msg", "pk"])
            if kind == "sig":
                sig2 = tamper_sig(sig, rng)
                pk2, msg2 = pk, msg
                exp = ref_verify(pk2, msg2, sig2)
            elif kind == "msg":
                msg2 = msg + bytes([rng.randrange(256)])
                pk2, sig2 = pk, sig
                exp = ref_verify(pk2, msg2, sig2)
            else:  # pk
                pk2 = bytes([pk[0] ^ 0x01]) + pk[1:]
                sig2, msg2 = sig, msg
                exp = ref_verify(pk2, msg2, sig2)

            if exp:
                # Tampered case still verifies (should not happen); redraw.
                continue

            cases.append({
                "tcId": tid, "kind": f"NEG:{kind}",
                "pk": pk2.hex(), "sig": sig2.hex(), "msg": msg2.hex(),
                "expected": False,
            })

        tid += 1
    return cases


# ============================================================================
# ANVIL / DEPLOY / JUDGE
# ============================================================================
def _rpc(url: str, method: str, params: list | None = None, timeout: float = 30) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "method": method,
                         "params": params or [], "id": 1}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def get_latest_block() -> int:
    return int(_rpc(RPC_FORK, "eth_blockNumber")["result"], 16)


@contextmanager
def anvil(port: int, fork_block: int):
    anvil_bin = "anvil"
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(anvil_bin), "--fork-url", RPC_FORK, "--fork-block-number", str(fork_block),
         "--chain-id", str(CHAIN_ID), "--block-time", str(BLOCK_TIME),
         "--port", str(port), "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=(sys.platform != "win32"),
    )
    try:
        deadline = time.time() + RPC_TIMEOUT
        while time.time() < deadline:
            try:
                if _rpc(rpc_url, "eth_chainId", timeout=2).get("result"):
                    break
            except Exception:
                time.sleep(0.5)
        else:
            raise RuntimeError("Anvil RPC timeout")
        yield rpc_url
    finally:
        if proc.poll() is None:
            try:
                if sys.platform == "win32":
                    tk = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"),
                                      "System32", "taskkill.exe")
                    subprocess.call([tk, "/F", "/T", "/PID", str(proc.pid)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait(timeout=5)
            except Exception:
                pass


def load_artifact():
    data = json.load(open(COMPILED_JSON, encoding="utf-8"))
    c = data["contracts"]["SlhDsaSha2128s.sol"]["SlhDsaSha2128s"]
    return c["abi"], c["evm"]["bytecode"]["object"]


def deploy(w3, abi, bytecode):
    acct = w3.eth.account.from_key(PRIVATE_KEY)
    contract = w3.eth.contract(abi=abi, bytecode=bytecode)
    txn = contract.constructor().build_transaction({
        "from": acct.address, "nonce": w3.eth.get_transaction_count(acct.address),
        "gas": DEPLOY_GAS, "gasPrice": w3.eth.gas_price, "chainId": CHAIN_ID,
    })
    signed = w3.eth.account.sign_transaction(txn, PRIVATE_KEY)
    receipt = w3.eth.wait_for_transaction_receipt(
        w3.eth.send_raw_transaction(signed.raw_transaction))
    if receipt["status"] != 1:
        raise RuntimeError("deploy failed")
    return w3.eth.contract(address=receipt.contractAddress, abi=abi), receipt


def judge_one(w3, contract, case: dict) -> dict:
    res = {"tid": case["tcId"], "kind": case["kind"], "status": "ERR",
           "gas": "-", "error": None}
    try:
        pk = bytes.fromhex(case["pk"])
        sig = bytes.fromhex(case["sig"])
        msg = bytes.fromhex(case["msg"])
        expected = case["expected"]

        if expected and (len(pk) != EXPECTED_PK_LEN or len(sig) != EXPECTED_SIG_LEN):
            raise ValueError(f"Malformed POS: pk={len(pk)}, sig={len(sig)}")

        # pqcrypto already pads internally; the contract needs explicit M'.
        fn = contract.functions.verifySlhDsaSha2128s(pk, build_m_prime(msg), sig)
        sender = w3.eth.account.from_key(PRIVATE_KEY).address

        try:
            got = bool(fn.call({"from": sender}))
        except Exception:
            if not expected:
                res["status"] = "PASS"
                return res
            raise

        if expected:
            try:
                res["gas"] = f"{fn.estimate_gas({'from': sender}):,}"
            except Exception:
                res["gas"] = "Est.Err"

        if got == expected:
            res["status"] = "PASS"
        else:
            res["status"] = "FAIL"
            res["error"] = f"Expected {expected}, got {got}"
    except Exception as e:
        res["status"] = "ERR"
        res["error"] = str(e)
    return res


# ============================================================================
# FORMATTING & COLORS
# ============================================================================
COL_TC = 6
COL_KIND = 10
COL_RSLT = 6
COL_GAS = 12
SEP = "-" * (COL_TC + COL_KIND + COL_RSLT + COL_GAS + 5)


def colorize(text: str, status: str) -> str:
    if status == "PASS":
        return f"{C_GREEN}{text}{C_RESET}"
    if status == "FAIL":
        return f"{C_RED}{text}{C_RESET}"
    if status == "ERR":
        return f"{C_YELLOW}{text}{C_RESET}"
    return text


def _row(tc: str, kind: str, rslt: str, gas: str, header: bool = False) -> str:
    """Align by plain text; only wrap the padded rslt field with ANSI codes."""
    rslt_padded = f"{rslt:<{COL_RSLT}}"
    colored = rslt_padded if header else colorize(rslt_padded, rslt)
    return f"{tc:<{COL_TC}}{kind:<{COL_KIND}}{colored}{gas:>{COL_GAS}}"


def run_fuzz_tests(w3, contract, cases: list[dict]) -> int:
    n_pos = sum(c["kind"] == "POS" for c in cases)
    print(f"{C_CYAN}Loaded {len(cases)} cases "
          f"(POS={n_pos}, NEG={len(cases)-n_pos}).{C_RESET}\n")

    print(f"{C_BOLD}{_row('TC', 'KIND', 'RSLT', 'GAS', header=True)}{C_RESET}")
    print(SEP)

    stats = {"PASS": 0, "FAIL": 0, "ERR": 0}
    gas_vals = []
    for case in cases:
        r = judge_one(w3, contract, case)
        stats[r["status"]] += 1
        if r["status"] == "PASS" and r["gas"].replace(",", "").isdigit():
            gas_vals.append(int(r["gas"].replace(",", "")))
        print(_row(str(r["tid"]), r["kind"], r["status"], r["gas"]))

    print(SEP)
    summary = [("Total", len(cases)), ("Pass", stats["PASS"]),
               ("Fail", stats["FAIL"]), ("Err", stats["ERR"])]
    if gas_vals:
        summary += [("Gas Min", f"{min(gas_vals):,}"), ("Gas Max", f"{max(gas_vals):,}"),
                    ("Gas Avg", f"{sum(gas_vals)//len(gas_vals):,}")]

    kw = max(len(k) for k, _ in summary)
    vw = max(len(str(v)) for _, v in summary)
    line = f"+{'-'*(kw+2)}+{'-'*(vw+2)}+"
    print(line)
    print(f"| {'SUMMARY':<{kw}} | {'VALUE':>{vw}} |")
    print(line)
    for k, v in summary:
        print(f"| {k:<{kw}} | {str(v):>{vw}} |")
    print(line)

    return 3 if stats["ERR"] else 1 if stats["FAIL"] else 0


def main() -> int:
    p = argparse.ArgumentParser(description="SLH-DSA-SHA2-128s FUZZ CI Runner")
    p.add_argument("--port", type=int, default=9545)
    p.add_argument("--cases", type=int, default=DEFAULT_CASES)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--dump", type=str, default="fuzz_cases.json",
                   help="write generated cases (incl. msg/pk/sig) to JSON for replay")
    p.add_argument("--replay", type=str, default=None,
                   help="replay cases from a dumped JSON instead of generating")
    args = p.parse_args()

    # Pin down pqcrypto internal padding semantics before doing anything else.
    try:
        assert_pqcrypto_pads_internally()
    except Exception as e:
        print(f"FATAL: self-check failed -- {e}")
        return 3

    if args.replay:
        with open(args.replay, encoding="utf-8") as f:
            cases = json.load(f)["cases"]
        print(f"{C_BOLD}Replaying {len(cases)} cases from {args.replay}{C_RESET}")
    else:
        print(f"{C_BOLD}SLH-DSA-SHA2-128s FUZZ "
              f"(seed={args.seed}, n={args.cases}){C_RESET}")
        cases = generate_cases(args.cases, args.seed)
        if not cases:
            print("No cases generated.")
            return 3
        with open(args.dump, "w", encoding="utf-8") as f:
            json.dump({"seed": args.seed, "cases": cases}, f, indent=2)
        print(f"Dumped {len(cases)} cases -> {args.dump}")

    try:
        block = get_latest_block()
    except Exception as e:
        print(f"fetch block failed: {e}")
        return 2

    print(f"{C_BOLD}SLH-DSA-SHA2-128s FUZZ for Algorithm 20 "
          f"slh_verify_internal(M', SIG, PK){C_RESET}")
    print(f"starting CI on port {args.port} ...")
    try:
        with anvil(args.port, block) as rpc:
            w3 = Web3(Web3.HTTPProvider(rpc))
            abi, bytecode = load_artifact()
            contract, receipt = deploy(w3, abi, bytecode)
            print(f"Deployed on Anvil gas used {receipt.gasUsed}")
            return run_fuzz_tests(w3, contract, cases)
    except Exception as e:
        print(f"FATAL: {e}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
