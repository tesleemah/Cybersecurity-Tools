"""pwtool - a small, layered password generator package.

config    -> constants only (no logic)
generator -> creating passwords + validating inputs (no printing, no input())
strength  -> entropy maths and ratings (no printing, no input())
cli       -> everything the user sees: arguments, prompts, output
"""
