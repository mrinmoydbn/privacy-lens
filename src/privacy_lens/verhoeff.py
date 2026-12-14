"""Verhoeff check digits for numeric identifiers and synthetic Aadhaar fixtures."""

# Verhoeff multiplication and permutation tables for fixture generation.
_MULTIPLY = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_PERMUTE = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INVERSE = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def generate_test_aadhaar(seed: int) -> str:
    # Leading zero is intentional for synthetic examples.
    if type(seed) is not int or not 0 <= seed < 10**10:
        raise ValueError("seed must be an integer in range 0 to 9999999999")
    prefix = f"0{seed:010d}"
    state = 0
    for position, digit in enumerate(reversed(prefix), start=1):
        state = _MULTIPLY[state][_PERMUTE[position % 8][int(digit)]]
    return prefix + str(_INVERSE[state])


def valid_checksum(value: str) -> bool:
    if not value or not value.isascii() or not value.isdecimal():
        return False
    state = 0
    for position, digit in enumerate(reversed(value)):
        state = _MULTIPLY[state][_PERMUTE[position % 8][int(digit)]]
    return state == 0
