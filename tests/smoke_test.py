"""Smoke test to verify the built package works correctly."""

from ddcCryptography import Cryptography, __version__

assert __version__, "Version should not be empty"
assert Cryptography, "Cryptography should be importable"

print(f"ddcCryptography {'.'.join(map(str, __version__))} OK")
