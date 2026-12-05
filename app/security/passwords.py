"""Password hashing with scrypt (built into Python's hashlib).

We never store a password. We store a random salt and the scrypt hash of
salt + password. scrypt is slow on purpose, so guessing passwords is expensive.
"""
import hashlib
import hmac
import secrets

# scrypt cost settings (the values recommended for interactive logins).
COST, BLOCK_SIZE, PARALLEL = 2 ** 14, 8, 1
MIN_LENGTH = 10


def hash_password(password):
    """Return text like 'scrypt$<salt>$<hash>' that is safe to store."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=COST, r=BLOCK_SIZE, p=PARALLEL)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password, stored):
    """True if `password` matches the stored hash."""
    try:
        _, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=COST, r=BLOCK_SIZE, p=PARALLEL)
    # compare_digest takes the same time for every input, so timing tells an attacker nothing.
    return hmac.compare_digest(digest.hex(), digest_hex)


def password_problem(password):
    """Return why a new password is too weak, or None if it is fine."""
    if len(password) < MIN_LENGTH:
        return f"The password must have at least {MIN_LENGTH} characters."
    if password.lower() == password or password.upper() == password:
        return "Use both upper-case and lower-case letters."
    if not any(char.isdigit() for char in password):
        return "Use at least one digit."
    return None
