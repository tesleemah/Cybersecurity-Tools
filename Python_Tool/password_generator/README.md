# Password Generator

A command-line tool that generates secure random passwords and rates their strength. Written in Python with no external dependencies.

## Features

- Cryptographically secure randomness (uses Python's `secrets` module, not `random`)
- Custom length (8–128 characters, default 16) and number of passwords
- Choose which character types to include: lowercase, uppercase, digits, symbols
- Option to exclude look-alike characters (`O`, `0`, `l`, `1`, `I`, ...)
- Guarantees at least one character of every enabled type
- Strength rating based on entropy (in bits)
- `--check` mode to rate an existing password
- Interactive mode when run with no arguments
- Clear error messages and a built-in help option

## Requirements

- Python 3.6 or newer
- No packages to install

## Project Structure

```
password_generator/
├── password_generator.py        # entry point (calls main)
├── pwtool/
│   ├── config.py                # constants (lengths, symbol set, thresholds)
│   ├── generator.py             # builds passwords and validates input
│   ├── strength.py              # entropy calculation and ratings
│   └── cli.py                   # arguments, prompts and output
└── tests/
    └── test_password_generator.py
```

The code is split into layers so each part has one job. `generator.py` and `strength.py` never print or ask for input, which keeps them easy to test. Only `cli.py` talks to the user.

## Usage

```bash
python3 password_generator.py [options]
```

Run with **no arguments** for interactive mode, where the tool asks for each setting.

### Options

| Option | Description |
|---|---|
| `-h`, `--help` | Show the help message |
| `-l`, `--length N` | Password length, 8–128 (default 16) |
| `-c`, `--count N` | How many passwords to generate (default 1) |
| `--no-upper` | Exclude uppercase letters |
| `--no-lower` | Exclude lowercase letters |
| `--no-digits` | Exclude digits |
| `--no-symbols` | Exclude symbols |
| `--no-ambiguous` | Exclude look-alike characters (`O`, `0`, `l`, `1`, ...) |
| `--check PASSWORD` | Only rate the strength of the given password |

### Examples

```bash
# One 16-character password (default)
python3 password_generator.py -l 20 -c 3

# Five 16-character passwords with no symbols
python3 password_generator.py -c 5 --no-symbols

# Easy to read and type: no look-alike characters
python3 password_generator.py -l 14 --no-ambiguous

# Check an existing password
python3 password_generator.py --check "MyPassw0rd!"

# Interactive mode
python3 password_generator.py
```

### Sample output

```
$ python3 password_generator.py -l 20 -c 2

hk=[V,ZUR!5Ak0Fz.Fbl   [VERY STRONG, 130 bits]
!07$zp.B*K*1Aw+2vw&P   [VERY STRONG, 130 bits]
```

```
$ python3 password_generator.py --check "Abc123!@#xyz"
Strength: STRONG (78 bits of entropy)
```

## How It Works

1. **Build pools.** One character pool is created for each enabled type.
2. **Guarantee variety.** One character is picked from every pool.
3. **Fill the rest.** The remaining characters are picked from all pools combined.
4. **Shuffle.** The result is shuffled securely so the guaranteed characters are not always at the start.
5. **Rate.** Entropy is calculated as `length × log2(pool size)`.

### Strength ratings

| Entropy | Rating |
|---|---|
| Under 40 bits | WEAK |
| 40–59 bits | FAIR |
| 60–79 bits | STRONG |
| 80 bits or more | VERY STRONG |

## Error Handling

The tool shows a clear message and exits with code 1 when:

- the length is outside 8–128
- the count is less than 1
- every character type is turned off
- an argument is invalid (for example `-l abc`)

A warning is shown (on stderr) for passwords shorter than 12 characters. Passwords are printed to stdout.

## Running the Tests

From the project folder:

```bash
python3 -m unittest -v
```

The 28 tests cover password generation, input validation, entropy calculations and the command-line interface. Run them from the project folder, not by running the test file directly, so Python can find the `pwtool` package.

## Limitations

- The strength rating only looks at length and character variety. It does not compare against lists of common or breached passwords, so a predictable password such as `Password1!` may still be rated higher than it deserves. This applies to `--check`.
- Generated passwords are only printed to the screen. They are not stored anywhere.

## Security Notes

- Generated passwords are random and independent of each other.
- Be careful when typing a real password after `--check`, because it may be saved in your shell history.

