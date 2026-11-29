"""App settings, read from environment variables (or a local .env file).

Secrets never live in the code: on your laptop they come from `.env`
(ignored by Git); on a server they come from the host's environment variables.
If a required value is missing, the app refuses to start.
"""

from functools import lru_cache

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


@lru_cache
def get_settings() -> Settings:
    return Settings()
