import sys
from typing import List

from .checks import evaluate
from .model import MAX_BYTES, InputError, load_hooks

USAGE = "error: expected HOOKS_JSON"


def read(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data: bytes = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read file")
    return data


def main(argv: List[str]) -> int:
    if len(argv) != 1 or argv[0] == "" or argv[0].startswith("--"):
        sys.stderr.write(USAGE + chr(10))
        return 2
    path = argv[0]
    try:
        entries = load_hooks(read(path))
    except InputError as exc:
        sys.stderr.write("error: %s: %s" % (path, exc) + chr(10))
        return 2
    lines = ["%s %s %s error: %s" % (path, name, code, text) for name, code, text in evaluate(entries)]
    lines.append("hooks: %d, findings: %d" % (len(entries), len(lines)))
    sys.stdout.write("".join(x + chr(10) for x in lines))
    return 1 if len(lines) > 1 else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments."""
    return main(sys.argv[1:])
