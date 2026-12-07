import json
from decimal import Decimal
from typing import Any, Dict, List, Tuple

MAX_BYTES = 1000000
MAX_HOOKS = 1000


class InputError(Exception):
    pass


class FloatLiteral(Decimal):
    """A JSON number written with a point or an exponent; a fee must be written as an integer."""


def no_constant(name: str) -> Any:
    raise InputError("the JSON constant %s is not allowed" % name)


def no_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise InputError("a key is repeated in one object")
        out[key] = value
    return out


def load_hooks(data: bytes) -> List[Any]:
    if len(data) > MAX_BYTES:
        raise InputError("the file is larger than 1,000,000 bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("the file is not UTF-8")
    try:
        top = json.loads(text, parse_float=FloatLiteral, parse_int=Decimal, parse_constant=no_constant, object_pairs_hook=no_duplicates)
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("the file is not valid JSON")
    if not isinstance(top, dict) or list(top.keys()) != ["hooks"]:
        raise InputError("the file must be an object with exactly the key hooks")
    hooks = top["hooks"]
    if not isinstance(hooks, list) or not 1 <= len(hooks) <= MAX_HOOKS:
        raise InputError("hooks must be a list of 1 to 1000 entries")
    return hooks
