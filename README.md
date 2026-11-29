# PVC backend

Backend for a multi-tenant parking, valet and car-wash SaaS (Egypt). Built with FastAPI, PostgreSQL and SQLAlchemy.

## Run it on your laptop

### 1. Install the tools (once)

- **Python 3.12+**
- **uv** (installs Python packages and runs the app): see https://docs.astral.sh/uv/getting-started/installation/
- **PostgreSQL 16**
  - Mac: install [Postgres.app](https://postgresapp.com), open it, press "Initialize".
  - Windows: download the installer from https://www.postgresql.org/download/windows/ and remember the password you set for the `postgres` user.

### 2. Create the databases (once)

Open `psql` (Postgres.app has a button for it; on Windows use "SQL Shell (psql)") and run:

```sql
CREATE USER pvc WITH PASSWORD 'pvc' CREATEDB;
CREATE DATABASE pvc OWNER pvc;       -- your dev data
CREATE DATABASE pvc_test OWNER pvc;  -- used only by the tests
```

### 3. Set up the project

```bash
uv sync                  # installs everything listed in pyproject.toml
cp .env.example .env     # then put the real password in .env (both lines)
```

### 4. Run

```bash
uv run uvicorn app.main:app --reload
```

- API docs (Swagger): http://localhost:8000/docs
- Health check: http://localhost:8000/health

### Create your first user (once)

There is no signup, so the first user is created from the terminal:

```bash
uv run python -m app.users.create_admin
```

It asks for your name, email and password, then saves you with a hashed password.

### 5. Test and lint

```bash
uv run pytest        # runs the tests against TEST_DATABASE_URL (must end with _test)
uv run ruff check .  # finds common mistakes
uv run ruff format . # formats the code
```

## Project layout

```
app/
  main.py          # creates the FastAPI app
  core/
    config.py      # settings read from .env / environment variables
    database.py    # database connection and the Base class for tables
  users/
    models.py      # the users table as a Python class
tests/             # automated tests
```

Feature modules (auth, users, companies, roles, invitations) are added step by step.
