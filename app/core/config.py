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


@lru_cache
def get_settings() -> Settings:
    return Settings()
