import contextlib
import io
import json
import os
import unittest
from typing import Any, Dict, List

from v4_hook_flag_check.checks import evaluate
from v4_hook_flag_check.cli import main
from v4_hook_flag_check.model import InputError, load_hooks
from v4_hook_flag_check.rules import ALL_HOOK_MASK, FLAGS, bit_of, decode, is_address

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = 0x1A2B3C4D5E6F00112233445566778899AABB0000
DYNAMIC = 8388608


def addr(n: int) -> str:
    return "0x" + format(n, "040x")


def entry(low: int, declared: List[str], fee: Any = 3000, name: str = "h") -> Dict[str, Any]:
    return {"name": name, "address": addr(BASE + low), "fee": fee, "declared": declared}


def codes(*entries: Any) -> List[str]:
    return [c for _, c, _ in evaluate(load_hooks(json.dumps({"hooks": list(entries)}).encode("utf-8")))]


def texts(*entries: Any) -> List[str]:
    return [t for _, _, t in evaluate(load_hooks(json.dumps({"hooks": list(entries)}).encode("utf-8")))]


def run(args: List[str]) -> List[object]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return [code, out.getvalue(), err.getvalue()]


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name + ".json")


def bad(data: bytes) -> str:
    try:
        load_hooks(data)
    except InputError as exc:
        return str(exc)
    return ""


class HookFlagTests(unittest.TestCase):
    def test_clean_file_exits_zero(self) -> None:
        self.assertEqual(codes(entry(0x2400, ["beforeInitialize", "afterAddLiquidity"])), [])
        code, out, err = run([sample("clean")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "hooks: 8, findings: 0" + chr(10))

    def test_decode_address_bits(self) -> None:
        self.assertEqual(decode(0x2400), ["beforeInitialize", "afterAddLiquidity"])
        self.assertEqual(decode(0xC0), ["beforeSwap", "afterSwap"])
        self.assertEqual(decode(int("0000000000000000000000000000000000002400", 16)), ["beforeInitialize", "afterAddLiquidity"])
        self.assertEqual(decode(0), [])
        self.assertEqual(decode(0x4000), [])
        self.assertEqual(decode(BASE + 0x40C0), ["beforeSwap", "afterSwap"])
        self.assertEqual(decode(ALL_HOOK_MASK), list(FLAGS))
        self.assertEqual(ALL_HOOK_MASK, 0x3FFF)
        for i, flag in enumerate(FLAGS):
            with self.subTest(flag=flag):
                self.assertEqual(bit_of(flag), 13 - i)
                self.assertEqual(decode(1 << (13 - i)), [flag])
        self.assertEqual(bit_of("beforeInitialize"), 13)
        self.assertEqual(bit_of("afterRemoveLiquidityReturnDelta"), 0)
        self.assertTrue(is_address(addr(0)) and is_address("0x" + "aB" * 20))
        for text in ("", "0x", "0x" + "a" * 39, "0x" + "a" * 41, "0X" + "a" * 40, "a" * 42, "0x" + "g" * 40):
            with self.subTest(text=text):
                self.assertFalse(is_address(text))

    def test_declared_vs_address(self) -> None:
        self.assertEqual(codes(entry(0xC0, ["afterSwap", "beforeSwap"])), [])
        self.assertEqual(codes(entry(0xC0, ["beforeSwap", "afterSwap", "beforeDonate"])), ["permission-mismatch"])
        self.assertEqual(texts(entry(0xC0, ["beforeSwap", "afterSwap", "beforeDonate"])), ["beforeDonate is declared but not set in the address"])
        self.assertEqual(texts(entry(0xC0, ["beforeSwap"])), ["afterSwap is set in the address but not declared"])
        self.assertEqual(codes(entry(0xC0, ["beforeSwap", "afterDonate"])), ["permission-mismatch", "permission-mismatch"])
        self.assertEqual(codes(entry(0x80, [])), ["permission-mismatch"])
        self.assertEqual(codes(entry(0x4000, [], fee=DYNAMIC)), [])
        self.assertEqual(codes(entry(0x40C0, ["beforeSwap", "afterSwap"])), [])
        self.assertEqual(codes(entry(0xC0, ["beforeSwap", "afterSwap", "beforeSwap"])), [])

    def test_return_delta_dependencies(self) -> None:
        cases = [(0x08, "beforeSwapReturnDelta", "beforeSwap"), (0x04, "afterSwapReturnDelta", "afterSwap"),
                 (0x02, "afterAddLiquidityReturnDelta", "afterAddLiquidity"), (0x01, "afterRemoveLiquidityReturnDelta", "afterRemoveLiquidity")]
        for low, delta, action in cases:
            with self.subTest(delta=delta):
                self.assertEqual(codes(entry(low, [delta])), ["return-delta-without-action"])
                self.assertEqual(texts(entry(low, [delta])), ["%s is set without %s" % (delta, action)])
                full = low | (1 << bit_of(action))
                self.assertEqual(codes(entry(full, [delta, action])), [])
        self.assertEqual(codes(entry(0x84, ["beforeSwap", "afterSwapReturnDelta"])), ["return-delta-without-action"])
        self.assertEqual(codes(entry(0x08, ["beforeSwap"])), ["permission-mismatch", "permission-mismatch", "return-delta-without-action"])
        self.assertEqual(codes(entry(0x08, ["beforeSwapReturnDelta", "beforeSwap"])), ["permission-mismatch", "return-delta-without-action"])

    def test_zero_flag_and_fee_rules(self) -> None:
        self.assertEqual(codes({"name": "z", "address": addr(0), "fee": 3000, "declared": []}), [])
        self.assertEqual(codes({"name": "z", "address": addr(0), "fee": DYNAMIC, "declared": []}), ["zero-hook-dynamic-fee"])
        self.assertEqual(codes(entry(0x4000, [], fee=3000)), ["no-flags"])
        self.assertEqual(codes(entry(0x4000, [], fee=DYNAMIC)), [])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=DYNAMIC)), [])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=1000000)), [])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=1000001)), ["fee-too-large"])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=DYNAMIC + 1)), ["fee-too-large"])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=DYNAMIC - 1)), ["fee-too-large"])
        self.assertEqual(codes(entry(0x40, ["afterSwap"], fee=0)), [])
        self.assertEqual(codes(entry(0x4000, [], fee=1000001)), ["no-flags", "fee-too-large"])
        self.assertEqual(codes({"name": "z", "address": addr(0), "fee": 1000001, "declared": []}), ["fee-too-large"])

    def test_input_hygiene_entries(self) -> None:
        ok = entry(0x40, ["afterSwap"])
        self.assertEqual(codes(dict(ok, address="0x2400")), ["bad-address"])
        self.assertEqual(codes(dict(ok, address="0x" + "z" * 40)), ["bad-address"])
        self.assertEqual(codes(dict(ok, address=5)), ["bad-address"])
        for field in ("name", "address", "fee", "declared"):
            with self.subTest(field=field):
                short = dict(ok)
                del short[field]
                self.assertEqual(codes(short), ["missing-field"])
                self.assertEqual(texts(short), ["the field %s is missing" % field])
        self.assertEqual(codes({}), ["missing-field"] * 4)
        self.assertEqual(codes(dict(ok, declared=["afterSwap", "beforeEverything", "AfterSwap"])), ["unknown-flag"])
        self.assertEqual(codes(dict(ok, declared="afterSwap")), ["bad-declared"])
        self.assertEqual(codes(dict(ok, declared=[1])), ["bad-declared"])
        self.assertEqual(codes(dict(ok, declared=["afterSwap"] * 101)), ["bad-declared"])
        for fee in (-1, "3000", None, True, [3000], 3000.0, 1e3):
            with self.subTest(fee=fee):
                self.assertEqual(codes(dict(ok, fee=fee)), ["bad-fee"])
        self.assertEqual(codes(dict(ok, name="bad name!")), ["bad-name"])
        self.assertEqual(codes(dict(ok, name=5)), ["bad-name"])
        self.assertEqual(codes(dict(ok, name="x" * 41)), ["bad-name"])
        self.assertEqual(codes(7), ["bad-entry"])
        self.assertEqual(codes([1]), ["bad-entry"])
        self.assertEqual(evaluate(load_hooks(json.dumps({"hooks": [7, dict(ok, name="n?")]}).encode("utf-8")))[1][0], "entry-2")
        self.assertEqual(codes(dict(ok, extra="ignored")), [])

    def test_file_level_input_errors(self) -> None:
        good = json.dumps({"hooks": [entry(0x40, ["afterSwap"])]}).encode("utf-8")
        self.assertEqual(bad(good), "")
        cases = [(b"", "the file is not valid JSON"), (good + b" x", "the file is not valid JSON"), (b"[]", "the file must be an object"),
                 (b'{"hooks": [], "x": 1}', "the file must be an object"), (b'{"hooks": []}', "hooks must be a list of 1 to 1000"),
                 (b'{"hooks": "x"}', "hooks must be a list of 1 to 1000"), (b'{"hooks": [1], "hooks": [2]}', "a key is repeated"),
                 (b'{"hooks": [NaN]}', "the JSON constant NaN"), (b"[" * 100000, "the file is not valid JSON"),
                 (b" " * 1000001, "the file is larger"), (bytes([255]), "the file is not UTF-8"),
                 (json.dumps({"hooks": [1] * 1001}).encode("utf-8"), "hooks must be a list of 1 to 1000")]
        for data, start in cases:
            with self.subTest(start=start):
                self.assertTrue(bad(data).startswith(start))

    def test_cli_output_and_exit_codes(self) -> None:
        usage = "error: expected HOOKS_JSON" + chr(10)
        for args in ([], ["a", "b"], [""], ["--bogus"]):
            with self.subTest(args=args):
                self.assertEqual(run(args), [2, "", usage])
        missing = sample("missing")
        self.assertEqual(run([missing]), [2, "", "error: %s: cannot read file" % missing + chr(10)])
        path = sample("mismatch")
        code, out, err = run([path])
        self.assertEqual((code, err), (1, ""))
        lines = out.splitlines()
        self.assertEqual(len(lines), 6)
        self.assertEqual(lines[0], "%s extra-declared permission-mismatch error: beforeDonate is declared but not set in the address" % path)
        self.assertEqual(lines[-1], "hooks: 5, findings: 5")
        for name, want in (("return_delta", 1), ("fee_rules", 1), ("hygiene", 1), ("bad_input", 2), ("clean", 0)):
            with self.subTest(name=name):
                self.assertEqual(run([sample(name)])[0], want)
        for name in os.listdir(os.path.join(ROOT, "samples")):
            result = run([os.path.join(ROOT, "samples", name)])
            self.assertTrue(all(32 <= ord(ch) < 127 or ch == chr(10) for ch in str(result[1]) + str(result[2])))


if __name__ == "__main__":
    unittest.main()
