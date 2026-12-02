"""CLI layer: the ONLY place that reads arguments, asks questions or prints.

It calls the generator and strength layers and formats what they return.
`main()` accepts argv and an input function so tests can drive it directly.
"""

import argparse
import sys

from . import config, generator, strength


def parse_arguments(argv):
    """Define and read command-line options."""
    parser = argparse.ArgumentParser(
        prog="password_generator.py",
        description="Generate secure random passwords and check their strength.",
        epilog="Run with no arguments for interactive mode.",
    )
    parser.add_argument("-l", "--length", type=int,
                        help=f"password length (default {config.DEFAULT_LENGTH})")
    parser.add_argument("-c", "--count", type=int, default=1,
                        help="how many passwords (default 1)")
    parser.add_argument("--no-upper", action="store_true", help="exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true", help="exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="exclude digits")
    parser.add_argument("--no-symbols", action="store_true", help="exclude symbols")
    parser.add_argument("--no-ambiguous", action="store_true",
                        help="exclude look-alike characters (O,0,l,1...)")
    parser.add_argument("--check", metavar="PASSWORD",
                        help="only check the strength of a password")
    return parser.parse_args(argv)


def ask_yes_no(question, input_fn=input):
    """Ask a y/n question; default is yes."""
    return input_fn(f"{question} [Y/n]: ").strip().lower() != "n"


def ask_int(prompt, default, input_fn=input):
    """Ask for a whole number, repeating until valid."""
    while True:
        raw = input_fn(f"{prompt} [{default}]: ").strip() or str(default)
        try:
            return int(raw)
        except ValueError:
            print("Please enter a whole number.")


def interactive_options(input_fn=input):
    """Prompt the user for options and return them as a dict."""
    print("=== Password Generator (interactive) ===")
    return {
        "length": ask_int("Length", config.DEFAULT_LENGTH, input_fn),
        "count": 1,
        "upper": ask_yes_no("Include uppercase?", input_fn),
        "lower": ask_yes_no("Include lowercase?", input_fn),
        "digits": ask_yes_no("Include digits?", input_fn),
        "symbols": ask_yes_no("Include symbols?", input_fn),
        "no_ambiguous": not ask_yes_no("Allow look-alike characters (O/0, l/1)?", input_fn),
    }


def options_from_args(args):
    """Turn parsed arguments into the same dict that interactive mode produces."""
    return {
        "length": args.length if args.length is not None else config.DEFAULT_LENGTH,
        "count": args.count,
        "upper": not args.no_upper,
        "lower": not args.no_lower,
        "digits": not args.no_digits,
        "symbols": not args.no_symbols,
        "no_ambiguous": args.no_ambiguous,
    }


def format_result(password, entropy, label):
    """Build the line shown for one password (pure function, easy to test)."""
    return f"{password}   [{label}, {entropy:.0f} bits]"


def main(argv=None, input_fn=input):
    """Run the tool. Returns an exit code (0 = success, 1 = error)."""
    if argv is None:
        argv = sys.argv[1:]
    args = parse_arguments(argv)

    # Mode 1: just check an existing password
    if args.check:
        entropy, label = strength.estimate_strength(args.check)
        print(f"Strength: {label} ({entropy:.0f} bits of entropy)")
        return 0

    # Mode 2: interactive if no arguments, otherwise use the CLI options
    opts = interactive_options(input_fn) if not argv else options_from_args(args)

    # Validate + generate (generator layer raises ValueError on bad input)
    try:
        generator.validate_length(opts["length"])
        generator.validate_count(opts["count"])
        pools = generator.build_pools(opts["upper"], opts["lower"], opts["digits"],
                                      opts["symbols"], opts["no_ambiguous"])
        passwords = [generator.generate_password(opts["length"], pools)
                     for _ in range(opts["count"])]
    except ValueError as err:
        print(f"[ERROR] {err}", file=sys.stderr)
        return 1

    if opts["length"] < config.RECOMMENDED_LENGTH:
        print(f"[WARNING] Passwords under {config.RECOMMENDED_LENGTH} "
              "characters are easier to crack.", file=sys.stderr)

    # Rate and display
    size = generator.pool_size(pools)
    print()
    for pw in passwords:
        entropy, label = strength.estimate_strength(pw, size)
        print(format_result(pw, entropy, label))
    return 0
