"""Generator layer: builds passwords and validates the rules.

This module never prints and never asks the user for anything, so it can be
tested (and reused) on its own.
"""

import secrets

from . import config


def build_pools(use_upper=True, use_lower=True, use_digits=True,
                use_symbols=True, no_ambiguous=False):
    """Return a list of character pools, one per enabled character type."""
    pools = []
    if use_lower:
        pools.append(config.LOWERCASE)
    if use_upper:
        pools.append(config.UPPERCASE)
    if use_digits:
        pools.append(config.DIGITS)
    if use_symbols:
        pools.append(config.SYMBOLS)

    if no_ambiguous:
        # Remove look-alike characters from every pool
        pools = ["".join(c for c in p if c not in config.AMBIGUOUS) for p in pools]
    return pools


def pool_size(pools):
    """Number of distinct characters a password can be drawn from."""
    return len(set("".join(pools)))


def validate_length(length):
    """Raise ValueError if the length is outside the allowed range."""
    if not config.MIN_LENGTH <= length <= config.MAX_LENGTH:
        raise ValueError(
            f"Length must be between {config.MIN_LENGTH} and {config.MAX_LENGTH}."
        )


def validate_count(count):
    """Raise ValueError if the count is less than 1."""
    if count < 1:
        raise ValueError("Count must be at least 1.")


def generate_password(length, pools):
    """Build one password that contains at least one char from every pool."""
    if not pools:
        raise ValueError("At least one character type must be enabled.")
    if length < len(pools):
        raise ValueError(
            f"Length must be at least {len(pools)} for the chosen character types."
        )

    # Step 1: guarantee one character from each pool
    chars = [secrets.choice(pool) for pool in pools]

    # Step 2: fill the remaining length from all pools combined
    all_chars = "".join(pools)
    chars += [secrets.choice(all_chars) for _ in range(length - len(chars))]

    # Step 3: shuffle securely so guaranteed chars aren't always at the start
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
