import string
from decimal import Decimal
from typing import Any, List, Optional, Tuple

from .model import FloatLiteral
from .rules import ALL_HOOK_MASK, DYNAMIC_FEE_FLAG, FLAGS, MAX_LP_FEE, RETURN_DELTA_PAIRS, decode, is_address

Finding = Tuple[str, str, str]
NAME_CHARS = string.ascii_letters + string.digits + "_.-"
FIELDS = ("name", "address", "fee", "declared")
MAX_DECLARED = 100


def display_name(entry: Any, index: int) -> str:
    name = entry.get("name") if isinstance(entry, dict) else None
    if isinstance(name, str) and 1 <= len(name) <= 40 and all(c in NAME_CHARS for c in name):
        return name
    return "entry-%d" % index


def read_fee(value: Any) -> Optional[Decimal]:
    if isinstance(value, Decimal) and not isinstance(value, FloatLiteral) and value >= 0:
        return value
    return None


def read_declared(value: Any) -> Tuple[Optional[List[str]], int]:
    """Return (known flag names, count of unknown names), or (None, 0) when the value is not a list of strings."""
    if not isinstance(value, list) or len(value) > MAX_DECLARED or not all(isinstance(v, str) for v in value):
        return None, 0
    return [v for v in value if v in FLAGS], sum(1 for v in value if v not in FLAGS)


def evaluate(entries: List[Any]) -> List[Finding]:
    """Return (name, reason_code, text) findings in entry order."""
    out: List[Finding] = []
    for index, entry in enumerate(entries, 1):
        name = display_name(entry, index)
        if not isinstance(entry, dict):
            out.append((name, "bad-entry", "the entry must be an object"))
            continue
        for field in FIELDS:
            if field not in entry:
                out.append((name, "missing-field", "the field %s is missing" % field))
        if "name" in entry and name.startswith("entry-") and entry["name"] != name:
            out.append((name, "bad-name", "name must be 1 to 40 letters, digits, . - or _"))
        address = entry.get("address")
        value = -1
        if "address" in entry:
            if isinstance(address, str) and is_address(address):
                value = int(address[2:], 16)
            else:
                out.append((name, "bad-address", "address must be 0x followed by 40 hex digits"))
        fee: Optional[Decimal] = None
        if "fee" in entry:
            fee = read_fee(entry["fee"])
            if fee is None:
                out.append((name, "bad-fee", "fee must be a non-negative integer"))
        declared: Optional[List[str]] = None
        if "declared" in entry:
            declared, unknown = read_declared(entry["declared"])
            if declared is None:
                out.append((name, "bad-declared", "declared must be a list of at most 100 strings"))
            elif unknown:
                out.append((name, "unknown-flag", "declared has %d name(s) that are not one of the 14 flag names" % unknown))
        if value >= 0:
            flags = decode(value)
            if declared is not None:
                for flag in FLAGS:
                    if flag in declared and flag not in flags:
                        out.append((name, "permission-mismatch", "%s is declared but not set in the address" % flag))
                    elif flag in flags and flag not in declared:
                        out.append((name, "permission-mismatch", "%s is set in the address but not declared" % flag))
            for delta, action in RETURN_DELTA_PAIRS:
                if delta in flags and action not in flags:
                    out.append((name, "return-delta-without-action", "%s is set without %s" % (delta, action)))
            if fee is not None:
                dynamic = fee == DYNAMIC_FEE_FLAG
                if value == 0 and dynamic:
                    out.append((name, "zero-hook-dynamic-fee", "the zero address cannot be used with the dynamic fee 0x800000"))
                elif value != 0 and value & ALL_HOOK_MASK == 0 and not dynamic:
                    out.append((name, "no-flags", "the address has no flag in its low 14 bits and the fee is not dynamic"))
        if fee is not None and fee != DYNAMIC_FEE_FLAG and fee > MAX_LP_FEE:
            out.append((name, "fee-too-large", "a fee other than 0x800000 must be at most 1000000"))
    return out
