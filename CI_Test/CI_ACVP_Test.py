#!/usr/bin/env python3
"""SLH-DSA-SHA2-128s ACVP AFT (Algorithm Functional Test) CI runner.

Runs the ACVP AFT vectors for SLH-DSA-SHA2-128s (pure, no pre-hash) against the
deployed SlhDsaSha2128s contract on a forked Anvil chain.

Exit: 0 pass, 1 mismatch, 2 env/RPC, 3 exception.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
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

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
COMPILED_JSON = PROJECT_ROOT / "build_artifacts" / "solc-v0.8.37_compiled_output.json"
JSON_PATH = SCRIPT_DIR / "internalProjection.json"


def find_anvil() -> str:
    return "anvil"


RPC_FORK = "https://ethereum-rpc.publicnode.com"
CHAIN_ID = 31337
BLOCK_TIME = 12
RPC_TIMEOUT = 60.0

# WARNING: This is a public Anvil private key. DO NOT use in production.
PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

DEPLOY_GAS = 6_000_000
EXPECTED_SIG_LEN = 7856
EXPECTED_PK_LEN = 32


def _rpc(url: str, method: str, params: list | None = None, timeout: float = 30) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "method": method, "params": params or [], "id": 1}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def get_latest_block() -> int:
    return int(_rpc(RPC_FORK, "eth_blockNumber")["result"], 16)


@contextmanager
def anvil(port: int, fork_block: int):
    anvil_bin = find_anvil()
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(anvil_bin), "--fork-url", RPC_FORK, "--fork-block-number", str(fork_block),
         "--chain-id", str(CHAIN_ID), "--block-time", str(BLOCK_TIME), "--port", str(port), "--silent"],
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
                    tk = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "System32", "taskkill.exe")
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
    receipt = w3.eth.wait_for_transaction_receipt(w3.eth.send_raw_transaction(signed.raw_transaction))
    if receipt["status"] != 1:
        raise RuntimeError("deploy failed")
    return w3.eth.contract(address=receipt.contractAddress, abi=abi), receipt


def build_m_prime(message: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError(f"ctx too long: {len(context)}")
    return b"\x00" + bytes([len(context)]) + context + message


def hx(s):
    return None if s is None else (bytes.fromhex(s) if s else b"")


def field(tc, group, name, required=False):
    v = tc.get(name, group.get(name))
    if v is None and required:
        raise KeyError(f"missing '{name}' in TC {tc.get('tcId')}")
    return v


def execute_single_test(w3, contract, tc, group) -> dict:
    res = {"tid": tc["tcId"], "status": "ERR", "gas": "-", "error": None}
    try:
        pk = hx(field(tc, group, "pk", True))
        sig = hx(field(tc, group, "signature", True))
        msg = hx(field(tc, group, "message", True))
        ctx = hx(field(tc, group, "context") or "")
        exp = bool(field(tc, group, "testPassed", True))

        if exp and (len(pk) != EXPECTED_PK_LEN or len(sig) != EXPECTED_SIG_LEN):
            raise ValueError(f"Malformed POS: pk={len(pk)}, sig={len(sig)}")

        fn = contract.functions.verifySlhDsaSha2128s(pk, build_m_prime(msg, ctx), sig)
        sender = w3.eth.account.from_key(PRIVATE_KEY).address

        try:
            got = bool(fn.call({"from": sender}))
        except Exception:
            if not exp:
                res["status"] = "PASS"
                return res
            raise

        if exp:
            try:
                res["gas"] = f"{fn.estimate_gas({'from': sender}):,}"
            except Exception:
                res["gas"] = "Est.Err"

        if got == exp:
            res["status"] = "PASS"
        else:
            res["status"] = "FAIL"
            res["error"] = f"Expected {exp}, got {got}"
    except Exception as e:
        res["status"] = "ERR"
        res["error"] = str(e)
    return res


# ============================================================================
# FORMATTING & COLORS
# ============================================================================
COL_TC = 6
COL_RSLT = 6
COL_GAS = 12
SEP = "-" * (COL_TC + COL_RSLT + COL_GAS + 4)


def colorize(text: str, status: str) -> str:
    if status == "PASS":
        return f"{C_GREEN}{text}{C_RESET}"
    if status == "FAIL":
        return f"{C_RED}{text}{C_RESET}"
    if status == "ERR":
        return f"{C_YELLOW}{text}{C_RESET}"
    return text


def _row(tc: str, rslt: str, gas: str, header: bool = False) -> str:
    """对齐基于纯文本，颜色只包裹已补齐的 rslt 字段，避免 ANSI 码破坏列宽。"""
    rslt_padded = f"{rslt:<{COL_RSLT}}"
    colored = rslt_padded if header else colorize(rslt_padded, rslt)
    return f"{tc:<{COL_TC}}{colored}{gas:>{COL_GAS}}"


def run_acvp_tests(w3, contract) -> int:
    data = json.load(open(JSON_PATH, encoding="utf-8"))
    groups = [g for g in data["testGroups"]
              if g.get("testType") == "AFT"
              and g.get("parameterSet") == "SLH-DSA-SHA2-128s"
              and g.get("preHash") == "pure"]
    if not groups:
        print("No matching test groups.")
        return 1

    total = sum(len(g["tests"]) for g in groups)
    print(f"{C_CYAN}Loaded {len(groups)} groups, {total} cases.{C_RESET}\n")

    print(f"{C_BOLD}{_row('TC', 'RSLT', 'GAS', header=True)}{C_RESET}")
    print(SEP)

    stats = {"PASS": 0, "FAIL": 0, "ERR": 0}
    gas_vals = []
    for g in groups:
        for tc in g["tests"]:
            r = execute_single_test(w3, contract, tc, g)
            stats[r["status"]] += 1
            if r["status"] == "PASS" and r["gas"].replace(",", "").isdigit():
                gas_vals.append(int(r["gas"].replace(",", "")))
            print(_row(str(r["tid"]), r["status"], r["gas"]))

    print(SEP)
    summary = [("Total", total), ("Pass", stats["PASS"]),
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
    p = argparse.ArgumentParser(description="SLH-DSA-SHA2-128s ACVP AFT CI Runner")
    p.add_argument("--port", type=int, default=9545)
    args = p.parse_args()

    try:
        block = get_latest_block()
    except Exception as e:
        print(f"fetch block failed: {e}")
        return 2

    print(f"{C_BOLD}SLH-DSA-SHA2-128s ACVP Test for Algorithm 20 slh_verify_internal(𝑀, SIG, PK){C_RESET}")
    print(f"starting CI on port {args.port} ...")
    try:
        with anvil(args.port, block) as rpc:
            w3 = Web3(Web3.HTTPProvider(rpc))
            abi, bytecode = load_artifact()
            contract, receipt = deploy(w3, abi, bytecode)
            print(f"Deployed on Anvil gas used {receipt.gasUsed}")
            return run_acvp_tests(w3, contract)
    except Exception as e:
        print(f"FATAL: {e}")
        return 3


if __name__ == "__main__":
    sys.exit(main())
