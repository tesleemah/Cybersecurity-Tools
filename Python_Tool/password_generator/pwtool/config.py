"""Configuration: every constant lives here so nothing is hard-coded elsewhere."""

import string

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
# One symbol set, used for BOTH generating and estimating strength
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"

# Characters that look alike and cause typing mistakes
AMBIGUOUS = "O0oIl1|`'\""

MIN_LENGTH = 8            # NIST SP 800-63B absolute minimum
MAX_LENGTH = 128
RECOMMENDED_LENGTH = 12   # below this we show a warning
DEFAULT_LENGTH = 16

# (upper bound in bits, label) - checked in order
STRENGTH_LEVELS = ((40, "WEAK"), (60, "FAIR"), (80, "STRONG"))
TOP_STRENGTH_LABEL = "VERY STRONG"
