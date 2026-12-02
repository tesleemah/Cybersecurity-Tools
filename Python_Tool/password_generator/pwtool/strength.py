"""Strength layer: entropy maths and ratings. No printing, no input()."""

import math
import string

from . import config


def guess_pool_size(password):
    """Guess the pool size from the character types found in a password."""
    size = 0
    if any(c in string.ascii_lowercase for c in password):
        size += len(config.LOWERCASE)
    if any(c in string.ascii_uppercase for c in password):
        size += len(config.UPPERCASE)
    if any(c in string.digits for c in password):
        size += len(config.DIGITS)
    if any(not c.isalnum() for c in password):
        size += len(config.SYMBOLS)
    return size


def calculate_entropy(length, size):
    """entropy (bits) = length * log2(pool size). Returns 0 for an empty pool."""
    if length <= 0 or size <= 1:
        return 0.0
    return length * math.log2(size)


def strength_label(entropy):
    """Convert entropy bits into a readable rating."""
    for upper_bound, label in config.STRENGTH_LEVELS:
        if entropy < upper_bound:
            return label
    return config.TOP_STRENGTH_LABEL


def estimate_strength(password, size=None):
    """Return (entropy_bits, label).

    For generated passwords pass the real pool `size`; for --check it is guessed.
    """
    if size is None:
        size = guess_pool_size(password)
    entropy = calculate_entropy(len(password), size)
    return entropy, strength_label(entropy)
