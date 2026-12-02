"""Entry point: creates the FastAPI app. Run with `uv run uvicorn app.main:app --reload`."""

from typing import Annotated

from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth.router import router as auth_router
from app.core import openapi
from app.core.config import get_settings
from app.core.database import get_db
from app.roles.router import router as roles_router
from app.users.router import router as users_router

settings = get_settings()

app = FastAPI(title=settings.app_name, version="0.1.0")
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(roles_router)
openapi.install(app)


@app.get("/health", tags=["health"], summary="Check the API is up")
def health(db: Annotated[Session, Depends(get_db)]) -> dict[str, str]:
    """Says the API is running and can reach the database. Used by monitoring."""
    db.execute(text("SELECT 1"))
    return {"status": "ok", "database": "ok", "environment": settings.environment}
