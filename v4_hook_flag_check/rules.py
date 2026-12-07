from typing import List

FLAGS = ("beforeInitialize", "afterInitialize", "beforeAddLiquidity", "afterAddLiquidity", "beforeRemoveLiquidity", "afterRemoveLiquidity",
         "beforeSwap", "afterSwap", "beforeDonate", "afterDonate", "beforeSwapReturnDelta", "afterSwapReturnDelta",
         "afterAddLiquidityReturnDelta", "afterRemoveLiquidityReturnDelta")
RETURN_DELTA_PAIRS = (("beforeSwapReturnDelta", "beforeSwap"), ("afterSwapReturnDelta", "afterSwap"),
                      ("afterAddLiquidityReturnDelta", "afterAddLiquidity"), ("afterRemoveLiquidityReturnDelta", "afterRemoveLiquidity"))
ALL_HOOK_MASK = (1 << 14) - 1
DYNAMIC_FEE_FLAG = 0x800000
MAX_LP_FEE = 1000000
HEX_DIGITS = "0123456789abcdefABCDEF"


def bit_of(flag: str) -> int:
    return 13 - FLAGS.index(flag)


def is_address(text: str) -> bool:
    return len(text) == 42 and text.startswith("0x") and all(c in HEX_DIGITS for c in text[2:])


def decode(address: int) -> List[str]:
    """Flags set in the low 14 bits of the address, in list order (bit 13 first)."""
    return [flag for flag in FLAGS if (address >> bit_of(flag)) & 1]
