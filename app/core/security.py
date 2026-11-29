"""Password hashing.

We never store real passwords, only an Argon2 hash of them. Argon2 is slow and
memory-hungry on purpose, so guessing passwords from a stolen database is very hard.
"""

from pwdlib import PasswordHash

_password_hash = PasswordHash.recommended()  # Argon2id with safe default settings


def hash_password(password: str) -> str:
    """Turn a plain password into a hash that is safe to store."""
    return _password_hash.hash(password)
