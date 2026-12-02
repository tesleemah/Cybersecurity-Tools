"""Unit tests. Run from the project folder with:  python3 -m unittest -v"""

import contextlib
import io
import unittest

from pwtool import cli, config, generator, strength


class TestBuildPools(unittest.TestCase):
    def test_all_types_by_default(self):
        self.assertEqual(len(generator.build_pools()), 4)

    def test_disabling_a_type_removes_its_pool(self):
        pools = generator.build_pools(use_symbols=False)
        self.assertEqual(len(pools), 3)
        self.assertNotIn(config.SYMBOLS, pools)

    def test_no_ambiguous_removes_lookalikes(self):
        joined = "".join(generator.build_pools(no_ambiguous=True))
        for ch in config.AMBIGUOUS:
            self.assertNotIn(ch, joined)

    def test_pool_size(self):
        self.assertEqual(generator.pool_size([config.DIGITS]), 10)


class TestValidation(unittest.TestCase):
    def test_length_boundaries(self):
        generator.validate_length(config.MIN_LENGTH)       # ok
        generator.validate_length(config.MAX_LENGTH)       # ok
        with self.assertRaises(ValueError):
            generator.validate_length(config.MIN_LENGTH - 1)
        with self.assertRaises(ValueError):
            generator.validate_length(config.MAX_LENGTH + 1)

    def test_count_must_be_positive(self):
        generator.validate_count(1)
        with self.assertRaises(ValueError):
            generator.validate_count(0)


class TestGeneratePassword(unittest.TestCase):
    def test_exact_length(self):
        pools = generator.build_pools()
        for n in (8, 16, 64):
            self.assertEqual(len(generator.generate_password(n, pools)), n)

    def test_contains_every_enabled_type(self):
        pools = generator.build_pools()
        for _ in range(200):                      # repeat: it is random
            pw = generator.generate_password(8, pools)
            self.assertTrue(any(c in config.LOWERCASE for c in pw))
            self.assertTrue(any(c in config.UPPERCASE for c in pw))
            self.assertTrue(any(c in config.DIGITS for c in pw))
            self.assertTrue(any(c in config.SYMBOLS for c in pw))

    def test_only_uses_allowed_characters(self):
        pools = generator.build_pools(use_symbols=False, use_upper=False)
        allowed = set(config.LOWERCASE + config.DIGITS)
        for _ in range(100):
            self.assertTrue(set(generator.generate_password(20, pools)) <= allowed)

    def test_no_ambiguous_characters_generated(self):
        pools = generator.build_pools(no_ambiguous=True)
        for _ in range(100):
            pw = generator.generate_password(30, pools)
            self.assertFalse(set(pw) & set(config.AMBIGUOUS))

    def test_passwords_differ(self):
        pools = generator.build_pools()
        self.assertNotEqual(generator.generate_password(24, pools),
                            generator.generate_password(24, pools))

    def test_no_pools_raises(self):
        with self.assertRaises(ValueError):
            generator.generate_password(12, [])

    def test_length_shorter_than_pool_count_raises(self):
        with self.assertRaises(ValueError):
            generator.generate_password(3, generator.build_pools())


class TestStrength(unittest.TestCase):
    def test_entropy_known_value(self):
        # 8 lowercase letters: 8 * log2(26) = 37.6 bits
        self.assertAlmostEqual(strength.calculate_entropy(8, 26), 37.60, places=1)

    def test_entropy_empty(self):
        self.assertEqual(strength.calculate_entropy(0, 26), 0.0)
        self.assertEqual(strength.calculate_entropy(8, 0), 0.0)

    def test_labels_at_boundaries(self):
        self.assertEqual(strength.strength_label(39.9), "WEAK")
        self.assertEqual(strength.strength_label(40), "FAIR")
        self.assertEqual(strength.strength_label(60), "STRONG")
        self.assertEqual(strength.strength_label(80), "VERY STRONG")

    def test_guess_pool_size_uses_real_symbol_count(self):
        expected = 26 + 26 + 10 + len(config.SYMBOLS)
        self.assertEqual(strength.guess_pool_size("aA1!"), expected)

    def test_estimate_with_explicit_pool_size(self):
        entropy, label = strength.estimate_strength("x" * 10, size=10)
        self.assertAlmostEqual(entropy, 33.2, places=1)
        self.assertEqual(label, "WEAK")


class TestCli(unittest.TestCase):
    def run_cli(self, argv, inputs=None):
        """Run main() and capture (exit_code, stdout, stderr)."""
        feed = iter(inputs or [])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv, input_fn=lambda _prompt: next(feed))
        return code, out.getvalue(), err.getvalue()

    def test_generates_requested_count_and_length(self):
        code, out, _ = self.run_cli(["-l", "20", "-c", "3"])
        self.assertEqual(code, 0)
        lines = [l for l in out.splitlines() if l.strip()]
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(lines[0].split()[0]), 20)

    def test_length_too_short_is_error(self):
        code, _, err = self.run_cli(["-l", "6"])
        self.assertEqual(code, 1)
        self.assertIn("[ERROR]", err)

    def test_all_types_disabled_is_error(self):
        code, _, err = self.run_cli(["-l", "12", "--no-upper", "--no-lower",
                                     "--no-digits", "--no-symbols"])
        self.assertEqual(code, 1)
        self.assertIn("character type", err)

    def test_count_zero_is_error(self):
        code, _, err = self.run_cli(["-c", "0", "-l", "12"])
        self.assertEqual(code, 1)

    def test_short_password_shows_warning(self):
        code, _, err = self.run_cli(["-l", "10"])
        self.assertEqual(code, 0)
        self.assertIn("[WARNING]", err)

    def test_check_mode(self):
        code, out, _ = self.run_cli(["--check", "password1"])
        self.assertEqual(code, 0)
        self.assertIn("Strength:", out)

    def test_interactive_mode(self):
        # length, upper, lower, digits, symbols, allow look-alikes?
        code, out, _ = self.run_cli([], inputs=["12", "y", "y", "y", "n", "y"])
        self.assertEqual(code, 0)
        pw = out.strip().splitlines()[-1].split()[0]
        self.assertEqual(len(pw), 12)
        self.assertFalse(any(c in config.SYMBOLS for c in pw))

    def test_interactive_retries_bad_number(self):
        code, out, _ = self.run_cli([], inputs=["abc", "10", "y", "y", "y", "y", "y"])
        self.assertEqual(code, 0)
        self.assertIn("whole number", out)

    def test_bad_argument_exits(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                cli.main(["-l", "abc"])

    def test_format_result(self):
        self.assertEqual(cli.format_result("abc", 12.4, "WEAK"), "abc   [WEAK, 12 bits]")


if __name__ == "__main__":
    unittest.main()
