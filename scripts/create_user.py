"""Creates a user account:  python scripts/create_user.py <username> <admin|analyst|viewer>

The password is typed with getpass: it is not shown on screen and not saved in the shell history.
There is no default user and no default password in the code.
"""
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core import database  # noqa: E402
from app.security.users import ROLES, create_user  # noqa: E402


def main():
    """Ask the password twice and create the user."""
    if len(sys.argv) != 3 or sys.argv[2] not in ROLES:
        print(f"Usage: python scripts/create_user.py <username> <{'|'.join(ROLES)}>")
        return 2
    database.create_tables()
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Password again: "):
        print("The two passwords are different.")
        return 1
    try:
        create_user(sys.argv[1], password, sys.argv[2])
    except ValueError as problem:
        print(problem)
        return 1
    print(f"User {sys.argv[1]} ({sys.argv[2]}) created.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
