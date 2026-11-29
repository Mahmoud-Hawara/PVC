"""Create the first user from the terminal (there is no signup endpoint).

Run it with:

    uv run python -m app.users.create_admin

It asks for the user's details, checks them, hashes the password and saves the user.
"""

import re
from getpass import getpass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.users.models import User

MIN_PASSWORD_LENGTH = 8
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def create_user(db: Session, first_name: str, last_name: str, email: str, password: str) -> User:
    """Check the details, then save a new user with a hashed password.

    Raises ValueError with a readable message if something is wrong.
    """
    first_name = first_name.strip()
    last_name = last_name.strip()
    email = email.strip().lower()

    if not first_name or not last_name:
        raise ValueError("First name and last name are required.")
    if not EMAIL_PATTERN.match(email):
        raise ValueError(f"'{email}' does not look like a valid email.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if db.scalar(select(User).where(User.email == email)):
        raise ValueError(f"A user with the email '{email}' already exists.")

    user = User(
        first_name=first_name,
        last_name=last_name,
        email=email,
        password_hash=hash_password(password),
    )
    db.add(user)
    db.flush()
    return user


def main() -> None:
    first_name = input("First name: ")
    last_name = input("Last name: ")
    email = input("Email: ")
    password = getpass("Password: ")  # hidden while typing
    if getpass("Password again: ") != password:
        print("❌ The two passwords don't match.")
        raise SystemExit(1)

    with SessionLocal() as db:
        try:
            user = create_user(db, first_name, last_name, email, password)
        except ValueError as error:
            print(f"❌ {error}")
            raise SystemExit(1) from None
        db.commit()
        print(f"✅ User created: {user.full_name} <{user.email}>")


if __name__ == "__main__":
    main()
