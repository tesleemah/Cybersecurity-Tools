#!/usr/bin/env python3
"""Entry point - kept tiny on purpose. All logic lives in the pwtool package.

Examples:
    python3 password_generator.py                    # interactive mode
    python3 password_generator.py -l 20 -c 3
    python3 password_generator.py --check "MyPassw0rd!"
    python3 password_generator.py -h
"""

import sys

from pwtool.cli import main

if __name__ == "__main__":
    sys.exit(main())
