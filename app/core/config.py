"""App settings, read from environment variables (or a local .env file).

Secrets never live in the code: on your laptop they come from `.env`
(ignored by Git); on a server they come from the host's environment variables.
If a required value is missing, the app refuses to start.
"""

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "PVC API"
    environment: str = "local"  # local, test, staging, production
    database_url: str  # required, no default on purpose

    # Login tokens
    jwt_secret_key: str  # required: signs access tokens, keep it secret
    access_token_minutes: int = 15
    refresh_token_days: int = 1  # normal login
    remember_me_days: int = 30  # login with "remember me"

    # Brute-force protection (wrong logins within login_block_minutes):
    login_max_failures: int = 5  # for one email from one IP address
    login_max_failures_per_ip: int = 50  # from one IP address, any emails
    login_block_minutes: int = 15

    # Forgot / change password
    password_reset_minutes: int = 60  # how long a reset link works
    forgot_password_max_per_email: int = 3  # reset emails per email address per hour
    forgot_password_max_per_ip: int = 20  # forgot-password requests per IP per day
    reset_password_max_failures: int = 5  # wrong reset links per IP ...
    reset_password_block_minutes: int = 15  # ... within this many minutes
    change_password_max_failures: int = 5  # wrong current passwords per user ...
    change_password_block_minutes: int = 15  # ... within this many minutes

    # Email
    email_backend: Literal["console", "smtp", "memory"] = "console"  # see app/core/email.py
    email_from: str = "no-reply@pvc.local"
    frontend_url: str = "http://localhost:3000"  # used to build links inside emails
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
